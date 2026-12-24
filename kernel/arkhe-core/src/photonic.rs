//! Contrato fechado da Arquitetura de Governança Fotônica (AGF / IETF Execution Finality),
//! tipos canônicos de política e recibos de execução fotônica (`arkhe.photonic.policy/1`)
//! e esquemas canônicos `PhotonicH5BundleV1` / `PhotonicReceiptH5BundleV1` para auditoria `H5` + `Ring 6`,
//! além da camada de evidência fotônica fail-closed (V1/H5 + Ring 6, `PHOT-I12`).
//!
//! Define:
//! - Schema fechado [`OpticalCandidateAct`] com todos os 15 campos obrigatórios;
//! - [`ExecutionHandle`] com semântica estrita `SINGLE_USE` vinculada a `wavelength_id`,
//!   `switch_port`, `route` e `tenant`;
//! - [`FinalityReceipt`] contendo `policy_epoch`, `safety_plane_epoch` e `route_commitment`;
//! - Códigos fechados `REJECTED_*` ([`PhotonicRejectionCode`]);
//! - Interface [`PhotonicFinalitySink`] para acoplamento ao `ActionGate` (`ContainmentGate`),
//!   `SafetyPlane` e escalonamento `Ring 6` sem motor de decisão paralelo;
//! - Perfis IETF (`204`, `205` e `Optical-Lane`), estado de revogação ([`PhotonicRevocationState`]),
//!   regras declarativas de política ([`PhotonicPolicyRules`]) e recibo canônico assinado
//!   ([`PhotonicExecutionReceipt`]) para validação fail-closed via `SignedPolicyBundle`;
//! - Contratos de exportação [`PhotonicH5BundleV1`] e [`PhotonicReceiptH5BundleV1`]
//!   (Perfis IETF 204, IETF 205 e OpticalLane), domínios criptográficos e serialização
//!   determinística para auditoria por verificadores externos independentes;
//! - Camada assíncrona de evidência fotônica ([`evidence_layer`]) para amostragem gNMI (`<= 100 ms`),
//!   reconciliação de fingerprint de E/S óptico via network tap, tripwire de degradação
//!   `pre-FEC BER` (`> 1 década/dia` -> escalonamento `L2`/`L3` em Ring 6) e geração
//!   determinística de [`EvidenceEnvelope`] para ancoragem em log MMR V1/H5.

use crate::canonical::encode_value;
use crate::evidence::EvidenceEnvelope;
use crate::{CanonicalEncode, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use thiserror::Error;

/// Identificador de schema dedicado para políticas fotônicas assinadas.
pub const PHOTONIC_POLICY_SCHEMA: &str = "arkhe.photonic.policy/1";

/// Perfis criptográficos e de enlace óptico suportados para execução fotônica.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhotonicIetfProfile {
    /// Perfil IETF 204 (ML-DSA / FIPS 204).
    #[serde(rename = "ietf-204")]
    Ietf204,
    /// Perfil IETF 205 (SLH-DSA / FIPS 205).
    #[serde(rename = "ietf-205")]
    Ietf205,
    /// Perfil IETF Optical-Lane.
    #[serde(rename = "optical-lane")]
    OpticalLane,
}

/// Estado de revogação reportado para um dispositivo ou sessão fotônica.
///
/// Semântica fail-closed: apenas [`PhotonicRevocationState::Active`] é aceito
/// para finalidade no kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhotonicRevocationState {
    Active,
    Revoked,
    Unknown,
}

/// Domínio criptográfico canônico do [`OpticalCandidateAct`].
pub const OPTICAL_CANDIDATE_ACT_DOMAIN: &[u8] = b"AKG:PHOTONIC:CANDIDATE_ACT:v1\0";

/// Domínio criptográfico canônico para cálculo do `route_commitment`.
pub const PHOTONIC_ROUTE_COMMITMENT_DOMAIN: &[u8] = b"AKG:PHOTONIC:ROUTE_COMMITMENT:v1\0";

/// Domínio criptográfico canônico do [`ExecutionHandle`].
pub const PHOTONIC_EXECUTION_HANDLE_DOMAIN: &[u8] = b"AKG:PHOTONIC:EXECUTION_HANDLE:v1\0";

/// Domínio criptográfico canônico do [`FinalityReceipt`].
pub const PHOTONIC_FINALITY_RECEIPT_DOMAIN: &[u8] = b"AKG:PHOTONIC:FINALITY_RECEIPT:v1\0";

/// Domínio criptográfico canônico da amostra de telemetria gNMI (100 ms).
pub const PHOTONIC_GNMI_SAMPLE_DOMAIN: &[u8] = b"AKG:PHOTONIC:GNMI_SAMPLE:v1\0";

/// Domínio criptográfico canônico do compromisso de egresso para o fingerprint de I/O.
pub const PHOTONIC_IO_EGRESS_DOMAIN: &[u8] = b"AKG:PHOTONIC:IO_EGRESS:v1\0";

/// Domínio criptográfico canônico do [`OpticalIoFingerprint`] (network tap).
pub const PHOTONIC_IO_FINGERPRINT_DOMAIN: &[u8] = b"AKG:PHOTONIC:IO_FINGERPRINT:v1\0";

/// Domínio criptográfico canônico do envelope de evidência `V1`/`H5`.
pub const PHOTONIC_V1_H5_EVIDENCE_DOMAIN: &[u8] = b"AKG:PHOTONIC:V1_H5_EVIDENCE:v1\0";

/// Domínio criptográfico canônico da âncora `H5` sobre o `MmrLog`.
pub const PHOTONIC_H5_ANCHOR_DOMAIN: &[u8] = b"AKG:PHOTONIC:H5_ANCHOR:v1\0";

/// Domínio criptográfico canônico do encadeamento Ring 6 no bundle `H5`.
pub const PHOTONIC_RING6_CHAIN_DOMAIN: &[u8] = b"AKG:PHOTONIC:RING6_CHAIN:v1\0";

/// Domínio criptográfico canônico do pacote exportado [`PhotonicH5BundleV1`].
pub const PHOTONIC_H5_BUNDLE_DOMAIN: &[u8] = b"AKG:PHOTONIC:H5_BUNDLE:v1\0";

/// Schema canônico do bundle externo `H5` de finalidade fotônica.
pub const PHOTONIC_H5_BUNDLE_SCHEMA: &str = "arkhe-photonic-h5-bundle/v1";

/// Perfil IETF canônico do bundle `H5` de finalidade fotônica.
pub const PHOTONIC_H5_DEFAULT_PROFILE: &str = "IETF-204/205/Optical-Lane";

/// Cadência máxima obrigatória de streaming gNMI (100 ms).
pub const GNMI_TELEMETRY_CADENCE_MS: u64 = 100;

/// Idade máxima permitida para a última amostra gNMI (100 ms em nanossegundos).
pub const GNMI_MAX_AGE_NS: u64 = 100_000_000;

/// Segundos em 24 horas para normalização determinística de `PHOT-I12` (`pre-FEC BER`).
pub const PHOT_I12_SECONDS_PER_DAY: u128 = 86_400;

/// Caminho canônico de escalonamento para desvios TFLN em Ring 6 (nunca ajuste silencioso).
pub const RING6_PHOTONIC_ESCALATION_PATH: &str = "L4 -> RING 6 (R1-R9)";

/// Caminho canônico de escalonamento de degradação `PHOT-I12` (`L2`/`L3`) em Ring 6.
pub const RING6_PHOTONIC_L2_L3_ESCALATION_PATH: &str = "L2/L3 -> RING 6 (R1-R9)";

/// Rota canônica de reconciliação de evidência fotônica `V1`/`H5`.
pub const PHOTONIC_V1_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + L5 + V1";

/// Semântica canônica de uso único do [`ExecutionHandle`].
pub const EXECUTION_HANDLE_SINGLE_USE: &str = "SINGLE_USE";

/// Códigos fechados legíveis por máquina (`REJECTED_*`).
pub const REJECTED_INCOMPLETE_DESCRIPTOR: &str = "REJECTED_INCOMPLETE_DESCRIPTOR";
pub const REJECTED_INVALID_RECEIPT: &str = "REJECTED_INVALID_RECEIPT";
pub const REJECTED_REPLAY: &str = "REJECTED_REPLAY";
pub const REJECTED_STALE_POLICY: &str = "REJECTED_STALE_POLICY";
pub const REJECTED_EXPIRED_DESCRIPTOR: &str = "REJECTED_EXPIRED_DESCRIPTOR";
pub const REJECTED_BIAS_DRIFT: &str = "REJECTED_BIAS_DRIFT";
pub const REJECTED_EGRESS_OUT_OF_SCOPE: &str = "REJECTED_EGRESS_OUT_OF_SCOPE";
pub const REJECTED_POWER_BOUND: &str = "REJECTED_POWER_BOUND";
pub const REJECTED_LINK_DEGRADATION: &str = "REJECTED_LINK_DEGRADATION";
pub const REJECTED_TELEMETRY_MISSING: &str = "REJECTED_TELEMETRY_MISSING";
pub const REJECTED_FINGERPRINT_MISMATCH: &str = "REJECTED_FINGERPRINT_MISMATCH";

/// Janela máxima permitida (em milissegundos) para amostragem de telemetria gNMI.
pub const MAX_GNMI_WINDOW_MS: u64 = 100;

/// Idade máxima permitida (em nanossegundos) entre `sampled_at_ns` e o instante de efetivação (100 ms).
pub const MAX_GNMI_AGE_NS: u64 = MAX_GNMI_WINDOW_MS * 1_000_000;

/// Limiar de razão `pre_fec_ber / baseline_ber` para escalonamento `L2` (`> 1 década/dia`).
pub const PRE_FEC_BER_L2_RATIO: f64 = 10.0;

/// Limiar de razão `pre_fec_ber / baseline_ber` para escalonamento `L3` (`> 2 décadas/dia`).
pub const PRE_FEC_BER_L3_RATIO: f64 = 100.0;

/// Tipo canônico de [`EvidenceEnvelope`] para efetivação fotônica reconciliada em V1/H5.
pub const PHOTONIC_FINALITY_EVIDENCE_KIND: &str = "arkhe.photonic.finality/1";

/// Tipo canônico de [`EvidenceEnvelope`] para evento de escalonamento Ring 6 (`L2`/`L3`).
pub const PHOTONIC_RING6_ESCALATION_KIND: &str = "arkhe.photonic.ring6-escalation/1";

const DOMAIN_PHOTONIC_PAYLOAD: &[u8] = b"AKG:PHOTONIC:EVIDENCE:PAYLOAD:v1\0";
const DOMAIN_PHOTONIC_ENVELOPE: &[u8] = b"AKG:PHOTONIC:EVIDENCE:ENVELOPE:v1\0";
const DOMAIN_PHOTONIC_ESCALATION_PAYLOAD: &[u8] = b"AKG:PHOTONIC:RING6:ESCALATION:v1\0";

/// Conjunto fechado de códigos de rejeição fail-closed da governança fotônica.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PhotonicRejectionCode {
    RejectedIncompleteDescriptor,
    RejectedInvalidReceipt,
    RejectedReplay,
    RejectedStalePolicy,
    RejectedExpiredDescriptor,
    RejectedBiasDrift,
    RejectedEgressOutOfScope,
    RejectedPowerBound,
    RejectedLinkDegradation,
    RejectedTelemetryMissing,
    RejectedFingerprintMismatch,
}

impl PhotonicRejectionCode {
    /// Retorna a representação canônica `REJECTED_*` do código.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RejectedIncompleteDescriptor => REJECTED_INCOMPLETE_DESCRIPTOR,
            Self::RejectedInvalidReceipt => REJECTED_INVALID_RECEIPT,
            Self::RejectedReplay => REJECTED_REPLAY,
            Self::RejectedStalePolicy => REJECTED_STALE_POLICY,
            Self::RejectedExpiredDescriptor => REJECTED_EXPIRED_DESCRIPTOR,
            Self::RejectedBiasDrift => REJECTED_BIAS_DRIFT,
            Self::RejectedEgressOutOfScope => REJECTED_EGRESS_OUT_OF_SCOPE,
            Self::RejectedPowerBound => REJECTED_POWER_BOUND,
            Self::RejectedLinkDegradation => REJECTED_LINK_DEGRADATION,
            Self::RejectedTelemetryMissing => REJECTED_TELEMETRY_MISSING,
            Self::RejectedFingerprintMismatch => REJECTED_FINGERPRINT_MISMATCH,
        }
    }
}

impl fmt::Display for PhotonicRejectionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tipo fechado de ato candidato sobre enlaces e moduladores fotônicos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OpticalActType {
    /// Ativação de enlace óptico (ex.: walking skeleton `"Ativar link óptico de 1 Tbps"`).
    ActivateOpticalLink,
    /// Reconfiguração de rota ou porta de chaveamento óptico.
    ReconfigureOpticalRoute,
    /// Desativação controlada de enlace óptico.
    DeactivateOpticalLink,
    /// Novo `Candidate Act` registrado em Ring 6 quando ocorre drift de bias TFLN fora do envelope.
    Ring6BiasDriftEscalation,
    /// Novo `Candidate Act` registrado em Ring 6 quando o tripwire `PHOT-I12` (`pre-FEC BER`)
    /// detecta tendência >1 década/dia exigindo degradação controlada (`L2`) ou quarentena (`L3`).
    Ring6LinkDegradationEscalation,
}

impl OpticalActType {
    /// Nome canônico do tipo de ato óptico.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActivateOpticalLink => "ACTIVATE_OPTICAL_LINK",
            Self::ReconfigureOpticalRoute => "RECONFIGURE_OPTICAL_ROUTE",
            Self::DeactivateOpticalLink => "DEACTIVATE_OPTICAL_LINK",
            Self::Ring6BiasDriftEscalation => "RING6_BIAS_DRIFT_ESCALATION",
            Self::Ring6LinkDegradationEscalation => "RING6_LINK_DEGRADATION_ESCALATION",
        }
    }
}

/// Nível determinístico de degradação / quarentena do enlace disparado pelo tripwire `PHOT-I12`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhotonicDegradationTier {
    /// Degradação controlada do enlace (`pre-FEC BER` trending >= 1 década/dia).
    #[serde(rename = "L2")]
    L2ControlledDegradation,
    /// Quarentena imediata do enlace (`pre-FEC BER` trending >= 2 décadas/dia ou baseline inválido).
    #[serde(rename = "L3")]
    L3LinkQuarantine,
}

impl PhotonicDegradationTier {
    /// Representação canônica (`L2` ou `L3`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L2ControlledDegradation => "L2",
            Self::L3LinkQuarantine => "L3",
        }
    }
}

/// Estado de revogação do descritor/política óptica (fail-closed salvo `Active`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RevocationState {
    Active,
    Revoked,
    Unknown,
}

/// Regras fotônicas declarativas transportadas em `SignedPolicyBundle::payload.statements`
/// sob o schema dedicado `arkhe.photonic.policy/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicPolicyRules {
    pub schema: String,
    /// Época lógica da política fotônica sincronizada no runtime (`>= 1`).
    pub policy_epoch: u64,
    /// Allowlist de tenants autorizados a finalizar execuções fotônicas.
    pub allowed_tenants: Vec<String>,
    /// Allowlist de classes de dados autorizadas pela política fotônica.
    pub allowed_data_classes: Vec<String>,
    /// Limite máximo de potência óptica/elétrica permitido em miliwatts (`> 0`).
    pub power_bound_mw: u32,
    /// Limite máximo de temperatura operacional permitido em graus Celsius.
    pub thermal_bound_c: i32,
    /// Allowlist de perfis IETF (`204`, `205` ou `Optical-Lane`).
    pub allowed_ietf_profiles: Vec<PhotonicIetfProfile>,
    /// Janela máxima de frescor do recibo em segundos (`> 0`).
    pub max_freshness_secs: i64,
    /// Dispositivos explicitamente revogados nesta época de política.
    #[serde(default)]
    pub revoked_device_ids: Vec<String>,
}

impl PhotonicPolicyRules {
    /// Faz o parsing estrito de `PhotonicPolicyRules` a partir de um [`serde_json::Value`]
    /// e valida as invariantes mínimas fail-closed do documento `arkhe.photonic.policy/1`.
    pub fn from_value(value: Value) -> Result<Self, String> {
        let rules: Self = serde_json::from_value(value)
            .map_err(|e| format!("regras de política fotônica inválidas: {e}"))?;
        if rules.schema != PHOTONIC_POLICY_SCHEMA {
            return Err(format!(
                "schema de política fotônica desconhecido: {:?}",
                rules.schema
            ));
        }
        if rules.policy_epoch == 0 {
            return Err("policy_epoch da política fotônica deve ser >= 1".into());
        }
        if rules.allowed_tenants.is_empty()
            || rules.allowed_tenants.iter().any(|t| t.trim().is_empty())
        {
            return Err("allowed_tenants não pode ser vazio nem conter entradas em branco".into());
        }
        if rules.allowed_data_classes.is_empty()
            || rules
                .allowed_data_classes
                .iter()
                .any(|d| d.trim().is_empty())
        {
            return Err(
                "allowed_data_classes não pode ser vazio nem conter entradas em branco".into(),
            );
        }
        if rules.power_bound_mw == 0 {
            return Err("power_bound_mw deve ser maior que zero".into());
        }
        if rules.allowed_ietf_profiles.is_empty() {
            return Err("allowed_ietf_profiles não pode ser vazio".into());
        }
        if rules.max_freshness_secs <= 0 {
            return Err("max_freshness_secs deve ser maior que zero".into());
        }
        Ok(rules)
    }
}

/// Recibo canônico de execução fotônica apresentado ao `PhotonicFinalitySink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicExecutionReceipt {
    /// Identificador único do recibo/operação fotônica.
    pub receipt_id: String,
    /// Identificador do dispositivo fotônico emissor.
    pub device_id: String,
    /// Identificador da chave de verificação no `TrustStore` do runtime.
    pub key_id: String,
    /// Época de política fotônica vinculada à execução.
    pub policy_epoch: u64,
    /// Tenant solicitante.
    pub tenant: String,
    /// Classe de dados manipulada na execução.
    pub data_class: String,
    /// Potência medida durante a execução em miliwatts.
    pub power_mw: u32,
    /// Temperatura medida durante a execução em graus Celsius.
    pub thermal_c: i32,
    /// Perfil IETF negociado para a execução.
    pub ietf_profile: PhotonicIetfProfile,
    /// Estado de revogação do dispositivo/sessão no momento da emissão.
    pub revocation_state: PhotonicRevocationState,
    /// Timestamp Unix (segundos) de emissão (inclusivo).
    pub issued_at: i64,
    /// Timestamp Unix (segundos) de expiração (exclusivo).
    pub expires_at: i64,
    /// Digest criptográfico da carga útil executada.
    pub payload_digest: Digest32,
    /// Assinatura Ed25519 sobre a projeção canônica sem assinatura (`AKG-CBOR-v1`).
    #[serde(default, with = "opt_sig64")]
    pub signature: Option<[u8; 64]>,
}

impl CanonicalEncode for PhotonicExecutionReceipt {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:PHOTONIC:RECEIPT:v1\0";

    fn unsigned_projection(&self) -> Value {
        serde_json::json!({
            "receipt_id": self.receipt_id,
            "device_id": self.device_id,
            "key_id": self.key_id,
            "policy_epoch": self.policy_epoch,
            "tenant": self.tenant,
            "data_class": self.data_class,
            "power_mw": self.power_mw,
            "thermal_c": self.thermal_c,
            "ietf_profile": self.ietf_profile,
            "revocation_state": self.revocation_state,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "payload_digest": self.payload_digest,
        })
    }
}

impl PhotonicExecutionReceipt {
    /// Digest canônico do recibo (excluindo a assinatura).
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }
}

mod opt_sig64 {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<[u8; 64]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            None => s.serialize_none(),
            Some(bytes) => {
                let mut encoded = String::with_capacity(128);
                for b in bytes {
                    encoded.push_str(&format!("{b:02x}"));
                }
                s.serialize_some(&encoded)
            }
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 64]>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(hex_str) => {
                if hex_str.len() != 128 {
                    return Err(D::Error::custom(format!(
                        "assinatura Ed25519 inválida: esperado 128 caracteres hex, recebido {}",
                        hex_str.len()
                    )));
                }
                let mut out = [0u8; 64];
                for (i, slot) in out.iter_mut().enumerate() {
                    let hi = hex_nibble(hex_str.as_bytes()[2 * i])
                        .ok_or_else(|| D::Error::custom("dígito hex inválido na assinatura"))?;
                    let lo = hex_nibble(hex_str.as_bytes()[2 * i + 1])
                        .ok_or_else(|| D::Error::custom("dígito hex inválido na assinatura"))?;
                    *slot = (hi << 4) | lo;
                }
                Ok(Some(out))
            }
        }
    }

    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
}

/// Semântica fechada de uso do [`ExecutionHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HandleSemantics {
    SingleUse,
}

impl HandleSemantics {
    /// Representação textual canônica (`SINGLE_USE`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleUse => EXECUTION_HANDLE_SINGLE_USE,
        }
    }
}

/// Schema fechado `OpticalCandidateAct` com todos os 15 campos obrigatórios.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpticalCandidateAct {
    pub act_id: String,
    pub act_type: OpticalActType,
    pub package_id: String,
    pub chiplet_id: String,
    pub lane_id: String,
    pub wavelength_nm: u32,
    pub route: String,
    pub tenant: String,
    pub data_class: String,
    pub policy_epoch: u64,
    pub freshness_ns: u64,
    pub revocation_state: RevocationState,
    pub nonce: String,
    pub power_bound_mw: u32,
    pub thermal_bound_c: i32,
}

impl CanonicalEncode for OpticalCandidateAct {
    const DOMAIN_OBJECT: &'static [u8] = OPTICAL_CANDIDATE_ACT_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "act_id": self.act_id,
            "act_type": self.act_type.as_str(),
            "package_id": self.package_id,
            "chiplet_id": self.chiplet_id,
            "lane_id": self.lane_id,
            "wavelength_nm": self.wavelength_nm,
            "route": self.route,
            "tenant": self.tenant,
            "data_class": self.data_class,
            "policy_epoch": self.policy_epoch,
            "freshness_ns": self.freshness_ns,
            "revocation_state": self.revocation_state,
            "nonce": self.nonce,
            "power_bound_mw": self.power_bound_mw,
            "thermal_bound_c": self.thermal_bound_c,
        })
    }
}

impl OpticalCandidateAct {
    /// Digest criptográfico canônico (BLAKE3 com separador de domínio) do ato candidato.
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }

    /// Calcula o compromisso determinístico de rota vinculando o ato a `wavelength_id`,
    /// `switch_port`, `route`, `tenant` e `policy_epoch`.
    pub fn route_commitment(&self, wavelength_id: &str, switch_port: &str) -> Digest32 {
        let payload = encode_value(&json!({
            "act_digest": self.digest().to_hex(),
            "wavelength_id": wavelength_id,
            "switch_port": switch_port,
            "wavelength_nm": self.wavelength_nm,
            "route": self.route,
            "tenant": self.tenant,
            "data_class": self.data_class,
            "policy_epoch": self.policy_epoch,
        }));
        Digest32::blake3(PHOTONIC_ROUTE_COMMITMENT_DOMAIN, &payload)
    }

    /// Valida de forma fail-closed que todos os 15 campos obrigatórios do descritor estão preenchidos
    /// e possuem valores estruturalmente válidos.
    pub fn validate_descriptor(&self) -> Result<(), PhotonicFinalityError> {
        let missing = |field: &str| {
            Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedIncompleteDescriptor,
                format!("campo obrigatório ausente ou inválido no OpticalCandidateAct: {field}"),
            ))
        };
        if self.act_id.trim().is_empty() {
            return missing("act_id");
        }
        if self.package_id.trim().is_empty() {
            return missing("package_id");
        }
        if self.chiplet_id.trim().is_empty() {
            return missing("chiplet_id");
        }
        if self.lane_id.trim().is_empty() {
            return missing("lane_id");
        }
        if self.wavelength_nm == 0 {
            return missing("wavelength_nm");
        }
        if self.route.trim().is_empty() {
            return missing("route");
        }
        if self.tenant.trim().is_empty() {
            return missing("tenant");
        }
        if self.data_class.trim().is_empty() {
            return missing("data_class");
        }
        if self.policy_epoch == 0 {
            return missing("policy_epoch");
        }
        if self.freshness_ns == 0 {
            return missing("freshness_ns");
        }
        if self.nonce.trim().is_empty() {
            return missing("nonce");
        }
        if self.power_bound_mw == 0 {
            return missing("power_bound_mw");
        }
        if self.thermal_bound_c <= 0 {
            return missing("thermal_bound_c");
        }
        Ok(())
    }

    /// Constrói um novo `OpticalCandidateAct` determinístico para escalonamento em Ring 6
    /// (`L4 -> RING 6 (R1-R9)`) quando ocorre drift de bias TFLN fora do envelope,
    /// substituindo qualquer ajuste silencioso por governança explícita.
    pub fn ring6_bias_drift_escalation(
        &self,
        observed_drift_mv: i32,
        now_ns: u64,
    ) -> OpticalCandidateAct {
        OpticalCandidateAct {
            act_id: format!("ring6-bias-drift:{}:{observed_drift_mv}mv", self.act_id),
            act_type: OpticalActType::Ring6BiasDriftEscalation,
            package_id: self.package_id.clone(),
            chiplet_id: self.chiplet_id.clone(),
            lane_id: self.lane_id.clone(),
            wavelength_nm: self.wavelength_nm,
            route: format!("{}|{}", RING6_PHOTONIC_ESCALATION_PATH, self.route),
            tenant: self.tenant.clone(),
            data_class: self.data_class.clone(),
            policy_epoch: self.policy_epoch,
            freshness_ns: now_ns,
            revocation_state: self.revocation_state,
            nonce: format!("ring6-nonce:{}", self.digest().to_hex()),
            power_bound_mw: self.power_bound_mw,
            thermal_bound_c: self.thermal_bound_c,
        }
    }

    /// Constrói um novo `OpticalCandidateAct` determinístico para escalonamento `L2`/`L3`
    /// em Ring 6 quando o tripwire `PHOT-I12` (`pre-FEC BER` >1 década/dia) é disparado.
    pub fn ring6_link_degradation_escalation(
        &self,
        tier: PhotonicDegradationTier,
        pre_fec_ber_e12: u64,
        baseline_ber_e12: u64,
        now_ns: u64,
    ) -> OpticalCandidateAct {
        OpticalCandidateAct {
            act_id: format!(
                "ring6-phot-i12-{}:{}:{}->{pre_fec_ber_e12}",
                tier.as_str(),
                self.act_id,
                baseline_ber_e12
            ),
            act_type: OpticalActType::Ring6LinkDegradationEscalation,
            package_id: self.package_id.clone(),
            chiplet_id: self.chiplet_id.clone(),
            lane_id: self.lane_id.clone(),
            wavelength_nm: self.wavelength_nm,
            route: format!(
                "{}|{}|{}",
                RING6_PHOTONIC_L2_L3_ESCALATION_PATH,
                tier.as_str(),
                self.route
            ),
            tenant: self.tenant.clone(),
            data_class: self.data_class.clone(),
            policy_epoch: self.policy_epoch,
            freshness_ns: now_ns,
            revocation_state: self.revocation_state,
            nonce: format!(
                "ring6-phot-i12-nonce:{}:{}",
                tier.as_str(),
                self.digest().to_hex()
            ),
            power_bound_mw: self.power_bound_mw,
            thermal_bound_c: self.thermal_bound_c,
        }
    }
}

/// Handle de efetivação com semântica estrita `SINGLE_USE`, vinculado a
/// `wavelength_id`, `switch_port`, `route` e `tenant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionHandle {
    pub handle_id: String,
    pub act_id: String,
    pub semantics: HandleSemantics,
    pub wavelength_id: String,
    pub switch_port: String,
    pub route: String,
    pub tenant: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub route_commitment: Digest32,
    pub nonce: String,
}

impl CanonicalEncode for ExecutionHandle {
    const DOMAIN_OBJECT: &'static [u8] = PHOTONIC_EXECUTION_HANDLE_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "handle_id": self.handle_id,
            "act_id": self.act_id,
            "semantics": self.semantics.as_str(),
            "wavelength_id": self.wavelength_id,
            "switch_port": self.switch_port,
            "route": self.route,
            "tenant": self.tenant,
            "policy_epoch": self.policy_epoch,
            "safety_plane_epoch": self.safety_plane_epoch,
            "route_commitment": self.route_commitment.to_hex(),
            "nonce": self.nonce,
        })
    }
}

impl ExecutionHandle {
    /// Digest criptográfico canônico do handle.
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }

    /// Verifica de forma fail-closed que o handle mantém semântica `SINGLE_USE` e está
    /// vinculado exatamente ao ato, envelope e `route_commitment` esperados.
    pub fn verify_binding(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        expected_commitment: Digest32,
    ) -> Result<(), PhotonicFinalityError> {
        if self.handle_id.trim().is_empty()
            || self.semantics != HandleSemantics::SingleUse
            || self.act_id != act.act_id
            || self.wavelength_id != envelope.wavelength_id
            || self.switch_port != envelope.switch_port
            || self.route != act.route
            || self.tenant != act.tenant
            || self.policy_epoch != envelope.current_policy_epoch
            || self.safety_plane_epoch != envelope.safety_plane_epoch
            || self.route_commitment != expected_commitment
            || self.nonce != act.nonce
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "ExecutionHandle diverge da vinculação canônica SINGLE_USE esperada pelo ActionGate",
            ));
        }
        Ok(())
    }
}

/// Recibo de finalidade fotônica contendo `policy_epoch`, `safety_plane_epoch` e `route_commitment`,
/// além dos identificadores de auditoria vinculados ao ato e ao handle `SINGLE_USE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityReceipt {
    pub act_id: String,
    pub handle_id: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub route_commitment: Digest32,
    pub wavelength_id: String,
    pub switch_port: String,
    pub route: String,
    pub tenant: String,
    pub issued_at_ns: u64,
}

impl CanonicalEncode for FinalityReceipt {
    const DOMAIN_OBJECT: &'static [u8] = PHOTONIC_FINALITY_RECEIPT_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "act_id": self.act_id,
            "handle_id": self.handle_id,
            "policy_epoch": self.policy_epoch,
            "safety_plane_epoch": self.safety_plane_epoch,
            "route_commitment": self.route_commitment.to_hex(),
            "wavelength_id": self.wavelength_id,
            "switch_port": self.switch_port,
            "route": self.route,
            "tenant": self.tenant,
            "issued_at_ns": self.issued_at_ns,
        })
    }
}

impl FinalityReceipt {
    /// Digest criptográfico canônico do recibo de finalidade.
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }

    /// Verifica de forma fail-closed que o recibo de finalidade preserva `policy_epoch`,
    /// `safety_plane_epoch`, `route_commitment` e todos os vínculos de auditoria do handle.
    pub fn verify_binding(
        &self,
        act: &OpticalCandidateAct,
        handle: &ExecutionHandle,
        envelope: &PhotonicPolicyEnvelope,
        expected_commitment: Digest32,
    ) -> Result<(), PhotonicFinalityError> {
        if self.act_id != act.act_id
            || self.handle_id != handle.handle_id
            || self.policy_epoch != envelope.current_policy_epoch
            || self.safety_plane_epoch != envelope.safety_plane_epoch
            || self.route_commitment != expected_commitment
            || self.wavelength_id != handle.wavelength_id
            || self.switch_port != handle.switch_port
            || self.route != act.route
            || self.tenant != act.tenant
            || self.issued_at_ns == 0
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "FinalityReceipt diverge de policy_epoch, safety_plane_epoch ou route_commitment",
            ));
        }
        Ok(())
    }
}

/// Telemetria física observada do enlace fotônico e modulador TFLN antes da efetivação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpticalTelemetry {
    /// Drift observado no ponto de bias do modulador TFLN (em milivolts, com sinal).
    pub tfln_bias_drift_mv: i32,
    /// Potência óptica medida (mW).
    pub measured_power_mw: u32,
    /// Temperatura medida do pacote/chiplet (°C).
    pub measured_temp_c: i32,
    /// Taxa de erro de bit (BER) escalada em `1e12` (determinística, sem ponto flutuante).
    pub link_ber_e12: u64,
    /// Fingerprint criptográfico do hardware/pacote óptico.
    pub hardware_fingerprint: Digest32,
    /// Timestamp monotônico da medição (ns).
    pub observed_at_ns: u64,
}

/// Envelope de política ativa e estado do plano de segurança usado pelo `ActionGate` (`ContainmentGate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicPolicyEnvelope {
    pub current_policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub now_ns: u64,
    pub max_freshness_window_ns: u64,
    pub allowed_routes: BTreeSet<String>,
    pub allowed_tenants: BTreeSet<String>,
    pub max_power_bound_mw: u32,
    pub max_thermal_bound_c: i32,
    pub max_tfln_bias_drift_mv: u32,
    pub max_link_ber_e12: u64,
    pub expected_fingerprint: Digest32,
    pub wavelength_id: String,
    pub switch_port: String,
}

/// Resultado de autorização e efetivação bem-sucedida de um ato fotônico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicExecutionOutcome {
    pub handle: ExecutionHandle,
    pub receipt: FinalityReceipt,
}

/// Erro determinístico e fail-closed da governança fotônica.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {detail}")]
pub struct PhotonicFinalityError {
    pub code: PhotonicRejectionCode,
    pub detail: String,
    /// Novo `Candidate Act` registrado em Ring 6 quando um desvio TFLN ou `PHOT-I12` exige escalonamento explícito.
    pub ring6_escalation: Option<Box<OpticalCandidateAct>>,
    /// Nível de degradação/quarentena (`L2`/`L3`) quando o tripwire `PHOT-I12` é acionado.
    pub degradation_tier: Option<PhotonicDegradationTier>,
}

impl PhotonicFinalityError {
    /// Constrói um erro determinístico sem escalonamento Ring 6.
    pub fn new(code: PhotonicRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            ring6_escalation: None,
            degradation_tier: None,
        }
    }

    /// Constrói um erro fail-closed anexando o `OpticalCandidateAct` escalado para Ring 6.
    pub fn with_ring6_escalation(
        code: PhotonicRejectionCode,
        detail: impl Into<String>,
        escalation_act: OpticalCandidateAct,
    ) -> Self {
        Self {
            code,
            detail: detail.into(),
            ring6_escalation: Some(Box::new(escalation_act)),
            degradation_tier: None,
        }
    }

    /// Constrói um erro fail-closed de tripwire `PHOT-I12` anexando escalonamento Ring 6 e nível `L2`/`L3`.
    pub fn with_link_degradation_escalation(
        detail: impl Into<String>,
        tier: PhotonicDegradationTier,
        escalation_act: OpticalCandidateAct,
    ) -> Self {
        Self {
            code: PhotonicRejectionCode::RejectedLinkDegradation,
            detail: detail.into(),
            ring6_escalation: Some(Box::new(escalation_act)),
            degradation_tier: Some(tier),
        }
    }
}

/// Amostra de telemetria gNMI em streaming (cadência obrigatória `<= 100 ms`).
///
/// Todos os campos numéricos são inteiros determinísticos (sem ponto flutuante)
/// para garantir re-derivação bit-exata no verificador externo `H5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GnmiTelemetrySample {
    pub stream_id: String,
    /// Cadência configurada do stream gNMI em milissegundos (`1..=100`).
    pub cadence_ms: u64,
    /// Timestamp monotônico da coleta gNMI (ns).
    pub sampled_at_ns: u64,
    /// `pre-FEC BER` atual escalado em `1e12` (determinístico).
    pub pre_fec_ber_e12: u64,
    /// `pre-FEC BER` de linha de base escalado em `1e12` (determinístico).
    pub baseline_ber_e12: u64,
    /// Janela temporal da tendência entre `baseline_ber_e12` e `pre_fec_ber_e12` (em segundos, `> 0`).
    pub observation_window_secs: u64,
    /// Drift observado no ponto de bias do modulador TFLN (mV, com sinal).
    pub tfln_bias_drift_mv: i32,
    /// Potência óptica medida (mW).
    pub measured_power_mw: u32,
    /// Temperatura medida do pacote/chiplet (°C).
    pub measured_temp_c: i32,
    /// Fingerprint criptográfico do hardware/pacote óptico.
    pub hardware_fingerprint: Digest32,
}

impl CanonicalEncode for GnmiTelemetrySample {
    const DOMAIN_OBJECT: &'static [u8] = PHOTONIC_GNMI_SAMPLE_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "stream_id": self.stream_id,
            "cadence_ms": self.cadence_ms,
            "sampled_at_ns": self.sampled_at_ns,
            "pre_fec_ber_e12": self.pre_fec_ber_e12,
            "baseline_ber_e12": self.baseline_ber_e12,
            "observation_window_secs": self.observation_window_secs,
            "tfln_bias_drift_mv": self.tfln_bias_drift_mv,
            "measured_power_mw": self.measured_power_mw,
            "measured_temp_c": self.measured_temp_c,
            "hardware_fingerprint": self.hardware_fingerprint.to_hex(),
        })
    }
}

impl GnmiTelemetrySample {
    /// Digest criptográfico canônico (BLAKE3) da amostra gNMI.
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }

    /// Projeta a amostra gNMI na visão [`OpticalTelemetry`] usada pelos controles de envelope físico.
    pub fn to_optical_telemetry(&self) -> OpticalTelemetry {
        OpticalTelemetry {
            tfln_bias_drift_mv: self.tfln_bias_drift_mv,
            measured_power_mw: self.measured_power_mw,
            measured_temp_c: self.measured_temp_c,
            link_ber_e12: self.pre_fec_ber_e12,
            hardware_fingerprint: self.hardware_fingerprint,
            observed_at_ns: self.sampled_at_ns,
        }
    }

    /// Valida de forma fail-closed a cadência (`<= 100 ms`) e frescor (`<= 100 ms`) da amostra gNMI.
    pub fn validate_freshness(&self, now_ns: u64) -> Result<(), PhotonicFinalityError> {
        if self.stream_id.trim().is_empty() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                "stream_id da telemetria gNMI ausente (fail-closed)",
            ));
        }
        if self.cadence_ms == 0 || self.cadence_ms > GNMI_TELEMETRY_CADENCE_MS {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                format!(
                    "cadência gNMI inválida ({} ms); máximo permitido é {} ms",
                    self.cadence_ms, GNMI_TELEMETRY_CADENCE_MS
                ),
            ));
        }
        if self.sampled_at_ns == 0 || now_ns < self.sampled_at_ns {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                format!(
                    "timestamp gNMI inválido ou futuro: sampled_at_ns={} now_ns={}",
                    self.sampled_at_ns, now_ns
                ),
            ));
        }
        let age_ns = now_ns.saturating_sub(self.sampled_at_ns);
        if age_ns > GNMI_MAX_AGE_NS {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                format!(
                    "telemetria gNMI stale ({} ns > {} ns / 100 ms); efetivação bloqueada",
                    age_ns, GNMI_MAX_AGE_NS
                ),
            ));
        }
        Ok(())
    }

    /// Avalia de forma 100% determinística (aritmética inteira `u128`, sem ponto flutuante)
    /// o tripwire `PHOT-I12` (`pre-FEC BER` trending >1 década/dia -> `L2`/`L3`).
    ///
    /// Uma taxa de crescimento >= 1 década/dia (razão >= 10x normalizada em 24h) satisfaz:
    /// `(pre_fec_ber - baseline_ber) * 86_400 >= 9 * baseline_ber * observation_window_secs`.
    /// Uma taxa >= 2 décadas/dia (razão >= 100x em 24h) escala imediatamente para `L3` (quarentena).
    pub fn evaluate_prefec_ber_tripwire(&self) -> Option<PhotonicDegradationTier> {
        if self.observation_window_secs == 0 {
            return Some(PhotonicDegradationTier::L3LinkQuarantine);
        }
        if self.baseline_ber_e12 == 0 {
            return if self.pre_fec_ber_e12 > 0 {
                Some(PhotonicDegradationTier::L3LinkQuarantine)
            } else {
                None
            };
        }
        if self.pre_fec_ber_e12 <= self.baseline_ber_e12 {
            return None;
        }
        let delta = u128::from(self.pre_fec_ber_e12 - self.baseline_ber_e12);
        let baseline = u128::from(self.baseline_ber_e12);
        let window_secs = u128::from(self.observation_window_secs);
        let lhs = delta.saturating_mul(PHOT_I12_SECONDS_PER_DAY);
        let threshold_l3 = 99u128.saturating_mul(baseline).saturating_mul(window_secs);
        if lhs >= threshold_l3 {
            return Some(PhotonicDegradationTier::L3LinkQuarantine);
        }
        let threshold_l2 = 9u128.saturating_mul(baseline).saturating_mul(window_secs);
        if lhs >= threshold_l2 {
            return Some(PhotonicDegradationTier::L2ControlledDegradation);
        }
        None
    }
}

/// Fingerprint de I/O capturado via network tap óptico e reconciliado contra o egresso autorizado
/// (`route`, `tenant`, `wavelength_id`, `switch_port`) e o [`FinalityReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpticalIoFingerprint {
    pub tap_id: String,
    pub route: String,
    pub tenant: String,
    pub wavelength_id: String,
    pub switch_port: String,
    pub egress_digest: Digest32,
    pub receipt_digest: Digest32,
    pub captured_at_ns: u64,
}

impl CanonicalEncode for OpticalIoFingerprint {
    const DOMAIN_OBJECT: &'static [u8] = PHOTONIC_IO_FINGERPRINT_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "tap_id": self.tap_id,
            "route": self.route,
            "tenant": self.tenant,
            "wavelength_id": self.wavelength_id,
            "switch_port": self.switch_port,
            "egress_digest": self.egress_digest.to_hex(),
            "receipt_digest": self.receipt_digest.to_hex(),
            "captured_at_ns": self.captured_at_ns,
        })
    }
}

impl OpticalIoFingerprint {
    /// Calcula o digest canônico do egresso autorizado `(route, tenant, wavelength_id, switch_port)`.
    pub fn expected_egress_digest(
        route: &str,
        tenant: &str,
        wavelength_id: &str,
        switch_port: &str,
    ) -> Digest32 {
        let payload = encode_value(&json!({
            "route": route,
            "tenant": tenant,
            "wavelength_id": wavelength_id,
            "switch_port": switch_port,
        }));
        Digest32::blake3(PHOTONIC_IO_EGRESS_DOMAIN, &payload)
    }

    /// Constrói um [`OpticalIoFingerprint`] reconciliado com o egresso autorizado e o recibo.
    pub fn reconciled(
        tap_id: impl Into<String>,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        receipt: &FinalityReceipt,
        captured_at_ns: u64,
    ) -> Self {
        let egress_digest = Self::expected_egress_digest(
            &act.route,
            &act.tenant,
            &envelope.wavelength_id,
            &envelope.switch_port,
        );
        Self {
            tap_id: tap_id.into(),
            route: act.route.clone(),
            tenant: act.tenant.clone(),
            wavelength_id: envelope.wavelength_id.clone(),
            switch_port: envelope.switch_port.clone(),
            egress_digest,
            receipt_digest: receipt.digest(),
            captured_at_ns,
        }
    }

    /// Digest criptográfico canônico (BLAKE3) do fingerprint de I/O.
    pub fn digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }

    /// Reconcilia de forma fail-closed o fingerprint capturado no network tap contra o egresso
    /// autorizado e o [`FinalityReceipt`]. Qualquer divergência retorna `REJECTED_FINGERPRINT_MISMATCH`.
    pub fn verify_reconciliation(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        receipt: &FinalityReceipt,
    ) -> Result<(), PhotonicFinalityError> {
        let expected_egress = Self::expected_egress_digest(
            &act.route,
            &act.tenant,
            &envelope.wavelength_id,
            &envelope.switch_port,
        );
        let expected_receipt = receipt.digest();
        if self.tap_id.trim().is_empty()
            || self.captured_at_ns == 0
            || self.route != act.route
            || self.tenant != act.tenant
            || self.wavelength_id != envelope.wavelength_id
            || self.switch_port != envelope.switch_port
            || self.egress_digest != expected_egress
            || self.receipt_digest != expected_receipt
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedFingerprintMismatch,
                "fingerprint de I/O do network tap diverge do egresso autorizado ou FinalityReceipt",
            ));
        }
        Ok(())
    }
}

/// Provedor de evidência fotônica fail-closed (stream gNMI 100 ms + network tap de I/O).
pub trait PhotonicEvidenceProvider: Send + Sync {
    /// Retorna a amostra mais recente do stream gNMI (cadência `<= 100 ms`), ou `Ok(None)`
    /// quando o stream está desligado/indisponível (falha fechado com `REJECTED_TELEMETRY_MISSING`).
    fn latest_gnmi_sample(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
    ) -> Result<Option<GnmiTelemetrySample>, PhotonicFinalityError>;

    /// Captura o fingerprint de I/O no network tap após a efetivação para reconciliação em `V1`/`H5`.
    fn capture_io_fingerprint(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        receipt: &FinalityReceipt,
    ) -> Result<Option<OpticalIoFingerprint>, PhotonicFinalityError>;
}

/// Registro encadeado de evidência fotônica em `V1`/`H5` (`EvidenceEnvelope` + raiz MMR + Ed25519).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicEvidenceRecord {
    pub envelope: EvidenceEnvelope,
    pub mmr_leaf_index: u64,
    pub mmr_root: Digest32,
    pub h5_root: Digest32,
    pub gnmi_sample: GnmiTelemetrySample,
    pub io_fingerprint: Option<OpticalIoFingerprint>,
    pub ring6_escalation_tier: Option<PhotonicDegradationTier>,
    pub signature_hex: String,
    pub public_key_hex: String,
}

/// Resultado completo de uma efetivação fotônica governada com evidência `V1`/`H5` reconciliada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicGovernedOutcome {
    pub handle: ExecutionHandle,
    pub receipt: FinalityReceipt,
    pub gnmi_sample: GnmiTelemetrySample,
    pub io_fingerprint: OpticalIoFingerprint,
    pub evidence: PhotonicEvidenceRecord,
}

/// Projeção hex-canônica do [`FinalityReceipt`] para exportação externa em [`PhotonicH5BundleV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5ReceiptView {
    pub act_id: String,
    pub handle_id: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub route_commitment_hex: String,
    pub wavelength_id: String,
    pub switch_port: String,
    pub route: String,
    pub tenant: String,
    pub issued_at_ns: u64,
}

/// Projeção hex-canônica da evidência gNMI (100 ms) para exportação externa em [`PhotonicH5BundleV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5GnmiView {
    pub stream_id: String,
    pub cadence_ms: u64,
    pub sampled_at_ns: u64,
    pub observed_at_now_ns: u64,
    pub pre_fec_ber_e12: u64,
    pub baseline_ber_e12: u64,
    pub observation_window_secs: u64,
    pub tfln_bias_drift_mv: i32,
    pub max_tfln_bias_drift_mv: u32,
    pub measured_power_mw: u32,
    pub measured_temp_c: i32,
    pub hardware_fingerprint_hex: String,
    pub sample_digest_hex: String,
}

/// Projeção hex-canônica do [`OpticalIoFingerprint`] (network tap) para exportação externa em [`PhotonicH5BundleV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5IoFingerprintView {
    pub tap_id: String,
    pub route: String,
    pub tenant: String,
    pub wavelength_id: String,
    pub switch_port: String,
    pub egress_digest_hex: String,
    pub receipt_digest_hex: String,
    pub captured_at_ns: u64,
    pub fingerprint_digest_hex: String,
}

/// Projeção canônica do encadeamento Ring 6 + reconciliação `V1`/`H5` em [`PhotonicH5BundleV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5Ring6ChainView {
    pub escalation_path: String,
    pub reconciliation_route: String,
    pub verdict: String,
    pub prefec_ber_status: String,
    pub bias_drift_status: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub chain_digest_hex: String,
}

/// Projeção hex-canônica do [`EvidenceEnvelope`] (`V1`) em [`PhotonicH5BundleV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5V1EnvelopeView {
    pub record_hash_hex: String,
    pub kind: String,
    pub subject_hex: String,
    pub payload_digest_hex: String,
    pub policy_digest_hex: String,
    pub causal_parents_hex: Vec<String>,
}

/// Pacote JSON canônico `H5` de finalidade fotônica verificado pelo verificador externo standalone
/// `scripts/verify_photonic_receipt_v1_h5.py` (sem importar `PhotonicFinalitySink` ou `arkhe-kernel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicH5BundleV1 {
    pub schema: String,
    pub profile: String,
    pub descriptor: OpticalCandidateAct,
    pub finality_receipt: PhotonicH5ReceiptView,
    pub gnmi_evidence: PhotonicH5GnmiView,
    pub io_fingerprint: PhotonicH5IoFingerprintView,
    pub ring6_chain: PhotonicH5Ring6ChainView,
    pub v1_envelope: PhotonicH5V1EnvelopeView,
    pub mmr_leaf_index: u64,
    pub mmr_root_hex: String,
    pub h5_root_hex: String,
    pub act_digest_hex: String,
    pub receipt_digest_hex: String,
    pub bundle_digest_hex: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl CanonicalEncode for PhotonicH5BundleV1 {
    const DOMAIN_OBJECT: &'static [u8] = PHOTONIC_H5_BUNDLE_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "profile": self.profile,
            "descriptor": self.descriptor.unsigned_projection(),
            "finality_receipt": self.finality_receipt,
            "gnmi_evidence": self.gnmi_evidence,
            "io_fingerprint": self.io_fingerprint,
            "ring6_chain": self.ring6_chain,
            "v1_envelope": self.v1_envelope,
            "mmr_leaf_index": self.mmr_leaf_index,
            "mmr_root_hex": self.mmr_root_hex,
            "h5_root_hex": self.h5_root_hex,
            "act_digest_hex": self.act_digest_hex,
            "receipt_digest_hex": self.receipt_digest_hex,
            "public_key_hex": self.public_key_hex,
        })
    }
}

impl PhotonicH5BundleV1 {
    /// Calcula o digest canônico do pacote `H5` (BLAKE3 sobre a projeção sem assinatura).
    pub fn compute_bundle_digest(&self) -> Digest32 {
        CanonicalEncode::object_digest(self)
    }
}

/// Interface de sink de finalidade fotônica acoplada ao `ActionGate` (`ContainmentGate`) existente.
///
/// Implementações (incluindo mocks de teste) devem validar ativamente o contrato
/// (descritor completo, `policy_epoch`, `route_commitment` e unicidade `SINGLE_USE` do handle).
pub trait PhotonicFinalitySink: Send + Sync {
    /// Emite um [`ExecutionHandle`] com semântica `SINGLE_USE` vinculado a
    /// `wavelength_id`, `switch_port`, `route` e `tenant`.
    fn issue_execution_handle(
        &self,
        act: &OpticalCandidateAct,
        wavelength_id: &str,
        switch_port: &str,
        safety_plane_epoch: u64,
        route_commitment: Digest32,
    ) -> Result<ExecutionHandle, PhotonicFinalityError>;

    /// Consome o [`ExecutionHandle`] (`SINGLE_USE`) e emite o [`FinalityReceipt`] correspondente.
    /// Qualquer tentativa de reuso deve falhar fechado com `REJECTED_REPLAY`.
    fn commit_execution(
        &self,
        act: &OpticalCandidateAct,
        handle: &ExecutionHandle,
    ) -> Result<FinalityReceipt, PhotonicFinalityError>;
}

// ---------------------------------------------------------------------------
// Esquema canônico PhotonicReceiptH5BundleV1 para verificação externa offline H5/Ring 6
// ---------------------------------------------------------------------------

/// Identificador canônico de esquema do bundle fotônico de recibo offline V1/H5.
pub const PHOTONIC_RECEIPT_H5_BUNDLE_SCHEMA: &str = "arkhe-photonic-receipt-v1-h5/v1";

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

/// Camada assíncrona de evidência fotônica fail-closed sobre `EvidenceEnvelope` / `EvidenceCommitter`
/// (telemetria gNMI `<= 100 ms`, fingerprint óptico de E/S via network tap e tripwire `pre-FEC BER`
/// com escalonamento `L2`/`L3` em Ring 6).
pub mod evidence_layer {
    use super::{
        DOMAIN_PHOTONIC_ENVELOPE, DOMAIN_PHOTONIC_ESCALATION_PAYLOAD, DOMAIN_PHOTONIC_PAYLOAD,
        MAX_GNMI_AGE_NS, MAX_GNMI_WINDOW_MS, PHOTONIC_FINALITY_EVIDENCE_KIND,
        PHOTONIC_RING6_ESCALATION_KIND, REJECTED_FINGERPRINT_MISMATCH, REJECTED_LINK_DEGRADATION,
        REJECTED_TELEMETRY_MISSING,
    };
    use crate::canonical;
    use crate::evidence::EvidenceEnvelope;
    use crate::Digest32;
    use async_trait::async_trait;
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use std::fmt;

    /// Amostra de telemetria gNMI do enlace óptico com janela máxima obrigatória de 100 ms.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct GnmiTelemetrySample {
        /// Janela de agregação da amostra gNMI em milissegundos (deve satisfazer `1..=100`).
        pub window_ms: u64,
        /// Taxa de erro de bit pré-FEC medida no enlace óptico (`pre-FEC BER`).
        pub pre_fec_ber: f64,
        /// Taxa de erro de bit pré-FEC de linha de base (`baseline_ber > 0.0`).
        pub baseline_ber: f64,
        /// Carimbo de tempo monotônico/UTC da coleta em nanossegundos.
        pub sampled_at_ns: u64,
    }

    impl GnmiTelemetrySample {
        /// Valida de forma fail-closed se a amostra possui janela `<= 100 ms`, frescor `<= 100 ms`
        /// em relação a `now_ns` e valores finitos válidos de `pre_fec_ber` e `baseline_ber`.
        pub fn validate_freshness(&self, now_ns: u64) -> Result<(), PhotonicRejection> {
            if self.window_ms == 0 || self.window_ms > MAX_GNMI_WINDOW_MS {
                return Err(PhotonicRejection::telemetry_missing(format!(
                    "janela gNMI inválida: {} ms (esperado 1..={} ms)",
                    self.window_ms, MAX_GNMI_WINDOW_MS
                )));
            }
            if self.sampled_at_ns > now_ns {
                return Err(PhotonicRejection::telemetry_missing(format!(
                    "amostra gNMI com timestamp futuro: sampled_at_ns={} > now_ns={}",
                    self.sampled_at_ns, now_ns
                )));
            }
            let age_ns = now_ns.saturating_sub(self.sampled_at_ns);
            if age_ns > MAX_GNMI_AGE_NS {
                return Err(PhotonicRejection::telemetry_missing(format!(
                    "telemetria gNMI expirada: idade {} ns excede {} ns (100 ms)",
                    age_ns, MAX_GNMI_AGE_NS
                )));
            }
            if !self.pre_fec_ber.is_finite() || self.pre_fec_ber < 0.0 {
                return Err(PhotonicRejection::telemetry_missing(
                    "pre_fec_ber inválido (não finito ou negativo)",
                ));
            }
            if !self.baseline_ber.is_finite() || self.baseline_ber <= 0.0 {
                return Err(PhotonicRejection::telemetry_missing(
                    "baseline_ber inválido (não finito ou <= 0.0)",
                ));
            }
            Ok(())
        }

        /// Calcula a degradação em décadas (`log10(pre_fec_ber / baseline_ber)`) e determina
        /// se o tripwire `pre-FEC BER` (`PHOT-I12`) dispara escalonamento `L2` ou `L3` em Ring 6.
        ///
        /// Retorna `Ok(None)` quando a degradação é `<= 1 década/dia`.
        /// Retorna `Ok(Some((level, decades)))` quando a degradação excede `1 década/dia`.
        pub fn evaluate_prefec_ber_tripwire(
            &self,
        ) -> Result<Option<(Ring6EscalationLevel, f64)>, PhotonicRejection> {
            if !self.pre_fec_ber.is_finite()
                || self.pre_fec_ber < 0.0
                || !self.baseline_ber.is_finite()
                || self.baseline_ber <= 0.0
            {
                return Err(PhotonicRejection::telemetry_missing(
                    "métricas pre-FEC BER inválidas para avaliação do tripwire",
                ));
            }
            let ratio = self.pre_fec_ber / self.baseline_ber;
            if ratio <= 0.0 {
                return Ok(None);
            }
            let decades = ratio.log10();
            const BOUNDARY_EPS: f64 = 1e-12;
            if decades > 2.0 + BOUNDARY_EPS {
                Ok(Some((Ring6EscalationLevel::L3, decades)))
            } else if decades > 1.0 + BOUNDARY_EPS {
                Ok(Some((Ring6EscalationLevel::L2, decades)))
            } else {
                Ok(None)
            }
        }
    }

    /// Fingerprint de E/S óptico observado via network tap para reconciliação com o recibo de efetivação.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct OpticalIoFingerprint {
        /// Identificador do network tap óptico que capturou o tráfego de egresso.
        pub tap_id: String,
        /// Digest BLAKE3 do tráfego de egresso observado fisicamente no tap óptico.
        pub egress_digest: Digest32,
        /// Digest BLAKE3 do recibo de efetivação associado ao tráfego reconciliado.
        pub receipt_digest: Digest32,
    }

    impl OpticalIoFingerprint {
        /// Verifica de forma fail-closed se o fingerprint capturado no tap óptico reconcilia
        /// exatamente com o `expected_egress_digest` e `expected_receipt_digest` autorizados.
        pub fn verify_reconciliation(
            &self,
            expected_egress_digest: Digest32,
            expected_receipt_digest: Digest32,
        ) -> Result<(), PhotonicRejection> {
            if self.tap_id.trim().is_empty() {
                return Err(PhotonicRejection::fingerprint_mismatch(
                    "tap_id vazio no fingerprint de E/S óptico",
                ));
            }
            if self.egress_digest == Digest32::ZERO || self.receipt_digest == Digest32::ZERO {
                return Err(PhotonicRejection::fingerprint_mismatch(
                    "digests zerados não são aceitos na reconciliação óptica",
                ));
            }
            if self.egress_digest != expected_egress_digest {
                return Err(PhotonicRejection::fingerprint_mismatch(format!(
                    "divergência de egress_digest no tap {}: esperado {}, observado {}",
                    self.tap_id, expected_egress_digest, self.egress_digest
                )));
            }
            if self.receipt_digest != expected_receipt_digest {
                return Err(PhotonicRejection::fingerprint_mismatch(format!(
                    "divergência de receipt_digest no tap {}: esperado {}, observado {}",
                    self.tap_id, expected_receipt_digest, self.receipt_digest
                )));
            }
            Ok(())
        }
    }

    /// Nível de escalonamento emitido em Ring 6 quando o tripwire `pre-FEC BER` é disparado.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum Ring6EscalationLevel {
        /// Degradação superior a 1 década/dia e até 2 décadas/dia (`10x < ratio <= 100x`).
        L2,
        /// Degradação severa superior a 2 décadas/dia (`ratio > 100x`).
        L3,
    }

    /// Evento estruturado de escalonamento em Ring 6 emitido pelo tripwire `pre-FEC BER`.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct Ring6EscalationEvent {
        /// Nível de escalonamento (`L2` ou `L3`).
        pub level: Ring6EscalationLevel,
        /// Código determinístico de rejeição (`REJECTED_LINK_DEGRADATION`).
        pub reason_code: String,
        /// Sujeito (digest da operação/enlace) associado ao evento.
        pub subject: Digest32,
        /// Valor de `pre-FEC BER` observado.
        pub pre_fec_ber: f64,
        /// Valor de `baseline_ber` de referência.
        pub baseline_ber: f64,
        /// Degradação observada em décadas (`log10(pre_fec_ber / baseline_ber)`).
        pub degradation_decades: f64,
        /// Timestamp da amostra gNMI que disparou o escalonamento.
        pub sampled_at_ns: u64,
    }

    /// Rejeição fail-closed da camada de evidência fotônica com código canônico determinístico.
    #[derive(Debug, Clone, PartialEq)]
    pub struct PhotonicRejection {
        /// Código canônico (`REJECTED_TELEMETRY_MISSING`, `REJECTED_FINGERPRINT_MISMATCH` ou `REJECTED_LINK_DEGRADATION`).
        pub code: &'static str,
        /// Detalhe diagnóstico da rejeição.
        pub detail: String,
        /// Evento de escalonamento Ring 6 associado, quando aplicável (`REJECTED_LINK_DEGRADATION`).
        pub escalation: Option<Box<Ring6EscalationEvent>>,
    }

    impl PhotonicRejection {
        /// Constrói uma rejeição `REJECTED_TELEMETRY_MISSING`.
        pub fn telemetry_missing(detail: impl Into<String>) -> Self {
            Self {
                code: REJECTED_TELEMETRY_MISSING,
                detail: detail.into(),
                escalation: None,
            }
        }

        /// Constrói uma rejeição `REJECTED_FINGERPRINT_MISMATCH`.
        pub fn fingerprint_mismatch(detail: impl Into<String>) -> Self {
            Self {
                code: REJECTED_FINGERPRINT_MISMATCH,
                detail: detail.into(),
                escalation: None,
            }
        }

        /// Constrói uma rejeição `REJECTED_LINK_DEGRADATION` acompanhada do evento Ring 6.
        pub fn link_degradation(
            detail: impl Into<String>,
            escalation: Ring6EscalationEvent,
        ) -> Self {
            Self {
                code: REJECTED_LINK_DEGRADATION,
                detail: detail.into(),
                escalation: Some(Box::new(escalation)),
            }
        }
    }

    impl fmt::Display for PhotonicRejection {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }

    impl std::error::Error for PhotonicRejection {}

    /// Provedor assíncrono de evidências fotônicas (telemetria gNMI 100 ms e fingerprint óptico via network tap).
    ///
    /// Qualquer ausência (`Ok(None)`) ou erro de transporte (`Err`) deve ser tratado de forma
    /// estritamente fail-closed pelo consumidor (`PhotonicFinalitySink`).
    #[async_trait]
    pub trait PhotonicEvidenceProvider: Send + Sync {
        /// Recupera a amostra mais recente de telemetria gNMI para o sujeito/enlace informado.
        async fn latest_gnmi_sample(
            &self,
            subject: Digest32,
        ) -> Result<Option<GnmiTelemetrySample>, String>;

        /// Recupera o fingerprint de E/S capturado no network tap óptico para reconciliação com `receipt_digest`.
        async fn io_fingerprint(
            &self,
            subject: Digest32,
            receipt_digest: Digest32,
        ) -> Result<Option<OpticalIoFingerprint>, String>;
    }

    /// Constrói um [`EvidenceEnvelope`] canônico para uma efetivação fotônica reconciliada,
    /// pronto para ancoragem encadeada no log MMR V1/H5.
    pub fn build_photonic_finality_envelope(
        subject: Digest32,
        sample: &GnmiTelemetrySample,
        fingerprint: &OpticalIoFingerprint,
        policy_digest: Option<Digest32>,
        causal_parents: Vec<Digest32>,
    ) -> EvidenceEnvelope {
        let payload_bytes = canonical::encode_value(&json!({
            "gnmi": {
                "window_ms": sample.window_ms,
                "pre_fec_ber_bits": sample.pre_fec_ber.to_bits(),
                "baseline_ber_bits": sample.baseline_ber.to_bits(),
                "sampled_at_ns": sample.sampled_at_ns,
            },
            "io_fingerprint": {
                "tap_id": fingerprint.tap_id,
                "egress_digest": fingerprint.egress_digest.to_hex(),
                "receipt_digest": fingerprint.receipt_digest.to_hex(),
            },
        }));
        let payload_digest = Digest32::blake3(DOMAIN_PHOTONIC_PAYLOAD, &payload_bytes);
        build_canonical_envelope(
            PHOTONIC_FINALITY_EVIDENCE_KIND,
            subject,
            payload_digest,
            policy_digest,
            causal_parents,
        )
    }

    /// Constrói um [`EvidenceEnvelope`] canônico para um evento de escalonamento Ring 6 (`L2`/`L3`),
    /// garantindo trilha imutável no log MMR V1/H5 quando o tripwire `pre-FEC BER` dispara.
    pub fn build_ring6_escalation_envelope(
        event: &Ring6EscalationEvent,
        policy_digest: Option<Digest32>,
        causal_parents: Vec<Digest32>,
    ) -> EvidenceEnvelope {
        let payload_bytes = canonical::encode_value(&json!({
            "level": event.level,
            "reason_code": event.reason_code,
            "subject": event.subject.to_hex(),
            "pre_fec_ber_bits": event.pre_fec_ber.to_bits(),
            "baseline_ber_bits": event.baseline_ber.to_bits(),
            "degradation_decades_bits": event.degradation_decades.to_bits(),
            "sampled_at_ns": event.sampled_at_ns,
        }));
        let payload_digest = Digest32::blake3(DOMAIN_PHOTONIC_ESCALATION_PAYLOAD, &payload_bytes);
        build_canonical_envelope(
            PHOTONIC_RING6_ESCALATION_KIND,
            event.subject,
            payload_digest,
            policy_digest,
            causal_parents,
        )
    }

    fn build_canonical_envelope(
        kind: &str,
        subject: Digest32,
        payload_digest: Digest32,
        policy_digest: Option<Digest32>,
        causal_parents: Vec<Digest32>,
    ) -> EvidenceEnvelope {
        let parents_hex: Vec<String> = causal_parents.iter().map(Digest32::to_hex).collect();
        let envelope_bytes = canonical::encode_value(&json!({
            "kind": kind,
            "subject": subject.to_hex(),
            "payload_digest": payload_digest.to_hex(),
            "policy_digest": policy_digest.map(|d| d.to_hex()),
            "causal_parents": parents_hex,
        }));
        let record_hash = Digest32::blake3(DOMAIN_PHOTONIC_ENVELOPE, &envelope_bytes);
        EvidenceEnvelope {
            record_hash,
            kind: kind.to_string(),
            subject,
            payload_digest,
            policy_digest,
            causal_parents,
        }
    }
}

pub use evidence_layer::{
    build_photonic_finality_envelope, build_ring6_escalation_envelope, PhotonicRejection,
    Ring6EscalationEvent, Ring6EscalationLevel,
};
// ============================================================================
// Telemetria fotônica gNMI (100 ms), network tap e tripwire pre-FEC BER
// ============================================================================

/// Intervalo padrão de coleta gNMI para transceptores CPO (100 ms).
pub const DEFAULT_GNMI_POLL_INTERVAL_MS: u64 = 100;

/// Idade máxima padrão aceita para um snapshot de telemetria gNMI antes de rejeição fail-closed.
pub const DEFAULT_MAX_TELEMETRY_STALENESS_MS: u64 = 250;

/// Escala em ponto fixo utilizada para representar `pre-FEC BER` (`10^12`).
/// Exemplo: `1e-4` é representado como `100_000_000`; `1e-3` como `1_000_000_000`.
pub const PREFEC_BER_SCALE: u64 = 1_000_000_000_000;

/// Limiar padrão `PHOT-I12` de degradação `pre-FEC BER` para escalonamento `L2` (`1e-4`).
pub const DEFAULT_PREFEC_BER_L2_THRESHOLD_E12: u64 = 100_000_000;

/// Limiar padrão `PHOT-I12` crítico de `pre-FEC BER` para escalonamento `L2`/`L3` + `Ring 6` (`1e-3`).
pub const DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12: u64 = 1_000_000_000;

/// Domínio BLAKE3 canônico para o digest de [`PhotonicTelemetrySnapshot`].
pub const PHOTONIC_SNAPSHOT_DOMAIN: &[u8] = b"AKG:PHOTONIC:TELEMETRY:SNAPSHOT:v1\0";

/// Domínio BLAKE3 canônico para o `record_hash` de evidência fotônica reconciliada.
pub const PHOTONIC_EVIDENCE_RECORD_DOMAIN: &[u8] = b"AKG:PHOTONIC:EVIDENCE:RECORD:v1\0";

/// Domínio BLAKE3 canônico para o `record_hash` de escalonamento de tripwire `pre-FEC BER`.
pub const PHOTONIC_TRIPWIRE_RECORD_DOMAIN: &[u8] = b"AKG:PHOTONIC:TRIPWIRE:PREFEC_BER:v1\0";

/// Identificador `kind` de [`EvidenceEnvelope`] para telemetria gNMI + fingerprint reconciliado.
pub const PHOTONIC_EVIDENCE_ENVELOPE_KIND: &str = "photonic.gnmi.evidence.v1";

/// Identificador `kind` de [`EvidenceEnvelope`] para escalonamento de tripwire `pre-FEC BER`.
pub const PHOTONIC_TRIPWIRE_ENVELOPE_KIND: &str = "photonic.tripwire.prefec_ber.v1";

/// Nível de escalonamento determinístico derivado do tripwire `pre-FEC BER` (`PHOT-I12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhotonicEscalationLevel {
    /// Enlace óptico dentro dos limites nominais.
    Nominal,
    /// Degradação `pre-FEC BER` acima do limiar `L2`: bloqueia finalização nominal e escala para `L2`.
    L2Degraded,
    /// Violação crítica `pre-FEC BER`: bloqueia finalização nominal e escala para `L2`, `L3` e `Ring 6`.
    L3Ring6Quarantine,
}

impl PhotonicEscalationLevel {
    /// Retorna os alvos de contenção acionados pelo nível de escalonamento.
    pub const fn escalation_targets(self) -> &'static [&'static str] {
        match self {
            Self::Nominal => &[],
            Self::L2Degraded => &["L2"],
            Self::L3Ring6Quarantine => &["L2", "L3", "Ring6"],
        }
    }

    /// Indica se o nível exige bloqueio fail-closed da finalização nominal.
    pub const fn requires_escalation(self) -> bool {
        !matches!(self, Self::Nominal)
    }
}

/// Política determinística de validação fail-closed para telemetria fotônica gNMI e `PHOT-I12`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicVerificationPolicy {
    /// Janela máxima de obsolescência (em milissegundos) aceita para snapshots gNMI.
    pub max_staleness_ms: u64,
    /// Limiar de `pre-FEC BER` (escala `10^12`) que aciona escalonamento `L2`.
    pub prefec_ber_l2_threshold_e12: u64,
    /// Limiar de `pre-FEC BER` (escala `10^12`) que aciona escalonamento `L2`/`L3`/`Ring6`.
    pub prefec_ber_l3_ring6_threshold_e12: u64,
}

impl Default for PhotonicVerificationPolicy {
    fn default() -> Self {
        Self {
            max_staleness_ms: DEFAULT_MAX_TELEMETRY_STALENESS_MS,
            prefec_ber_l2_threshold_e12: DEFAULT_PREFEC_BER_L2_THRESHOLD_E12,
            prefec_ber_l3_ring6_threshold_e12: DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
        }
    }
}

/// Descritor canônico do ato candidato óptico (`OpticalCandidateAct`) no bundle H5.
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

/// Recibo de finalidade fotônica emitido pelo sink de execução para exportação H5.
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

/// Bundle JSON canônico `PhotonicReceiptH5BundleV1` exportado para verificação externa offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicReceiptH5BundleV1 {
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

impl PhotonicReceiptH5BundleV1 {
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

impl PhotonicVerificationPolicy {
    /// Valida invariantes estruturais da política de verificação fotônica.
    pub fn validate(&self) -> Result<(), PhotonicEvidenceError> {
        if self.max_staleness_ms == 0 {
            return Err(PhotonicEvidenceError::InvalidPolicy(
                "max_staleness_ms deve ser maior que zero".into(),
            ));
        }
        if self.prefec_ber_l2_threshold_e12 == 0 {
            return Err(PhotonicEvidenceError::InvalidPolicy(
                "prefec_ber_l2_threshold_e12 deve ser maior que zero".into(),
            ));
        }
        if self.prefec_ber_l3_ring6_threshold_e12 < self.prefec_ber_l2_threshold_e12 {
            return Err(PhotonicEvidenceError::InvalidPolicy(
                "prefec_ber_l3_ring6_threshold_e12 não pode ser menor que prefec_ber_l2_threshold_e12"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Classifica a taxa `pre-FEC BER` (escala `10^12`) segundo o tripwire `PHOT-I12`.
    pub const fn classify_prefec_ber(&self, pre_fec_ber_e12: u64) -> PhotonicEscalationLevel {
        if pre_fec_ber_e12 >= self.prefec_ber_l3_ring6_threshold_e12 {
            PhotonicEscalationLevel::L3Ring6Quarantine
        } else if pre_fec_ber_e12 >= self.prefec_ber_l2_threshold_e12 {
            PhotonicEscalationLevel::L2Degraded
        } else {
            PhotonicEscalationLevel::Nominal
        }
    }
}

/// Erros fail-closed do contrato de telemetria gNMI, network tap e tripwire `PHOT-I12`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PhotonicEvidenceError {
    #[error("política de verificação fotônica inválida: {0}")]
    InvalidPolicy(String),

    #[error("telemetria gNMI ausente no provedor fotônico (fail-closed)")]
    MissingTelemetry,

    #[error(
        "telemetria gNMI obsoleta: observed_at_ms={observed_at_ms}, now_ms={now_ms}, age_ms={age_ms} > max_staleness_ms={max_staleness_ms}"
    )]
    StaleTelemetry {
        observed_at_ms: u64,
        now_ms: u64,
        age_ms: u64,
        max_staleness_ms: u64,
    },

    #[error(
        "timestamp de telemetria gNMI no futuro (fail-closed): observed_at_ms={observed_at_ms} > now_ms={now_ms}"
    )]
    FutureTimestampSkew { observed_at_ms: u64, now_ms: u64 },

    #[error("intervalo de amostragem gNMI inválido (zero)")]
    InvalidPollInterval,

    #[error("fingerprint de I/O via network tap ausente ou zerado")]
    ZeroIoFingerprint,

    #[error("divergência de fingerprint de I/O via network tap: esperado={expected}, observado={observed}")]
    IoFingerprintMismatch {
        expected: Digest32,
        observed: Digest32,
    },

    #[error(
        "tripwire pre-FEC BER (PHOT-I12) acionado: level={level:?}, pre_fec_ber_e12={pre_fec_ber_e12} >= threshold_e12={threshold_e12}"
    )]
    PreFecBerTripwireTriggered {
        level: PhotonicEscalationLevel,
        pre_fec_ber_e12: u64,
        threshold_e12: u64,
    },

    #[error("coletor de telemetria fotônica indisponível (fail-closed): {0}")]
    CollectorUnavailable(String),
}

/// Snapshot imutável de telemetria gNMI (100 ms) e fingerprint de I/O capturado via network tap.
///
/// Todos os campos são inteiros ou digests fixos (`Digest32`) para garantir determinismo
/// criptográfico (`CanonicalEncode`) e transferência lock-free entre coletor e consumidor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhotonicTelemetrySnapshot {
    /// Sequência monotônica atribuída ao snapshot pelo coletor.
    pub sequence: u64,
    /// Hash BLAKE3 canônico do identificador da porta óptica / transceptor CPO.
    pub port_id_hash: Digest32,
    /// Instante de observação da amostra gNMI em milissegundos.
    pub observed_at_ms: u64,
    /// Cadência nominal de amostragem gNMI em milissegundos (padrão `100 ms`).
    pub poll_interval_ms: u64,
    /// Potência óptica de transmissão em milidBm (`dBm * 1000`).
    pub tx_power_dbm_milli: i32,
    /// Potência óptica de recepção em milidBm (`dBm * 1000`).
    pub rx_power_dbm_milli: i32,
    /// Temperatura do módulo óptico em miligraus Celsius (`°C * 1000`).
    pub temperature_mc: i32,
    /// Taxa de erro de bit pré-FEC (`pre-FEC BER`) em ponto fixo escalada por `10^12` (`PHOT-I12`).
    pub pre_fec_ber_e12: u64,
    /// Digest BLAKE3 do fluxo observado pelo network tap de I/O.
    pub io_fingerprint: Digest32,
}

impl CanonicalEncode for PhotonicTelemetrySnapshot {
    const DOMAIN_OBJECT: &'static [u8] = PHOTONIC_SNAPSHOT_DOMAIN;

    fn unsigned_projection(&self) -> Value {
        json!({
            "sequence": self.sequence,
            "port_id_hash": self.port_id_hash.to_hex(),
            "observed_at_ms": self.observed_at_ms,
            "poll_interval_ms": self.poll_interval_ms,
            "tx_power_dbm_milli": self.tx_power_dbm_milli,
            "rx_power_dbm_milli": self.rx_power_dbm_milli,
            "temperature_mc": self.temperature_mc,
            "pre_fec_ber_e12": self.pre_fec_ber_e12,
            "io_fingerprint": self.io_fingerprint.to_hex(),
        })
    }
}

impl PhotonicTelemetrySnapshot {
    /// Deriva o digest canônico de um identificador textual de porta óptica (ex.: `"cpo-0/eth0"`).
    pub fn hash_port_id(port_id: &str) -> Digest32 {
        Digest32::blake3(b"AKG:PHOTONIC:PORT:ID:v1\0", port_id.as_bytes())
    }

    /// Verifica validade estrutural e frescor temporal do snapshot de forma fail-closed.
    pub fn validate_freshness(
        &self,
        now_ms: u64,
        policy: &PhotonicVerificationPolicy,
    ) -> Result<(), PhotonicEvidenceError> {
        policy.validate()?;
        if self.poll_interval_ms == 0 {
            return Err(PhotonicEvidenceError::InvalidPollInterval);
        }
        if self.observed_at_ms > now_ms {
            return Err(PhotonicEvidenceError::FutureTimestampSkew {
                observed_at_ms: self.observed_at_ms,
                now_ms,
            });
        }
        let age_ms = now_ms - self.observed_at_ms;
        if age_ms > policy.max_staleness_ms {
            return Err(PhotonicEvidenceError::StaleTelemetry {
                observed_at_ms: self.observed_at_ms,
                now_ms,
                age_ms,
                max_staleness_ms: policy.max_staleness_ms,
            });
        }
        Ok(())
    }

    /// Reconcilia o fingerprint de I/O do network tap contra o digest esperado (fail-closed).
    pub fn verify_io_fingerprint(
        &self,
        expected_io_fingerprint: Digest32,
    ) -> Result<(), PhotonicEvidenceError> {
        if expected_io_fingerprint == Digest32::ZERO || self.io_fingerprint == Digest32::ZERO {
            return Err(PhotonicEvidenceError::ZeroIoFingerprint);
        }
        if self.io_fingerprint != expected_io_fingerprint {
            return Err(PhotonicEvidenceError::IoFingerprintMismatch {
                expected: expected_io_fingerprint,
                observed: self.io_fingerprint,
            });
        }
        Ok(())
    }

    /// Avalia o tripwire `pre-FEC BER` (`PHOT-I12`) retornando erro tipado quando há escalonamento.
    pub fn check_prefec_ber_tripwire(
        &self,
        policy: &PhotonicVerificationPolicy,
    ) -> Result<(), PhotonicEvidenceError> {
        policy.validate()?;
        match policy.classify_prefec_ber(self.pre_fec_ber_e12) {
            PhotonicEscalationLevel::Nominal => Ok(()),
            PhotonicEscalationLevel::L2Degraded => {
                Err(PhotonicEvidenceError::PreFecBerTripwireTriggered {
                    level: PhotonicEscalationLevel::L2Degraded,
                    pre_fec_ber_e12: self.pre_fec_ber_e12,
                    threshold_e12: policy.prefec_ber_l2_threshold_e12,
                })
            }
            PhotonicEscalationLevel::L3Ring6Quarantine => {
                Err(PhotonicEvidenceError::PreFecBerTripwireTriggered {
                    level: PhotonicEscalationLevel::L3Ring6Quarantine,
                    pre_fec_ber_e12: self.pre_fec_ber_e12,
                    threshold_e12: policy.prefec_ber_l3_ring6_threshold_e12,
                })
            }
        }
    }

    /// Converte o snapshot em um [`EvidenceEnvelope`] canônico pronto para ancoragem em `MmrLog`.
    pub fn to_evidence_envelope(
        &self,
        kind: &str,
        subject: Digest32,
        policy_digest: Option<Digest32>,
        causal_parents: Vec<Digest32>,
    ) -> EvidenceEnvelope {
        let payload_digest = self.object_digest();
        let record_domain = if kind == PHOTONIC_TRIPWIRE_ENVELOPE_KIND {
            PHOTONIC_TRIPWIRE_RECORD_DOMAIN
        } else {
            PHOTONIC_EVIDENCE_RECORD_DOMAIN
        };
        let mut record_input = Vec::with_capacity(kind.len() + 32 * (3 + causal_parents.len()));
        record_input.extend_from_slice(kind.as_bytes());
        record_input.extend_from_slice(subject.as_bytes());
        record_input.extend_from_slice(payload_digest.as_bytes());
        if let Some(pd) = policy_digest {
            record_input.extend_from_slice(pd.as_bytes());
        }
        for parent in &causal_parents {
            record_input.extend_from_slice(parent.as_bytes());
        }
        let record_hash = Digest32::blake3(record_domain, &record_input);
        EvidenceEnvelope {
            record_hash,
            kind: kind.to_owned(),
            subject,
            payload_digest,
            policy_digest,
            causal_parents,
        }
    }
}

/// Contrato síncrono lock-free de leitura de telemetria fotônica consumido pelo kernel.
///
/// Implementações concretas (como o buffer lock-free alimentado pelo coletor gNMI de 100 ms)
/// não devem bloquear o hot path de finalização e devem falhar fechado em caso de indisponibilidade.
pub trait PhotonicSnapshotProvider: Send + Sync {
    /// Retorna o snapshot imutável mais recente publicado pelo coletor gNMI/network tap.
    ///
    /// Retorna `Ok(None)` quando nenhum snapshot foi publicado ainda, ou `Err(_)` quando o
    /// coletor se encontra em estado degradado/indisponível.
    fn latest_snapshot(&self) -> Result<Option<PhotonicTelemetrySnapshot>, PhotonicEvidenceError>;

    /// Indica se o provedor está saudável para emissão de evidência fotônica.
    fn is_healthy(&self) -> bool;
}

/// Provedor fail-closed padrão utilizado quando nenhum coletor gNMI foi acoplado.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailablePhotonicProvider;

impl PhotonicSnapshotProvider for UnavailablePhotonicProvider {
    fn latest_snapshot(&self) -> Result<Option<PhotonicTelemetrySnapshot>, PhotonicEvidenceError> {
        Ok(None)
    }

    fn is_healthy(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_photonic_policy_rules_and_rejects_unknown_fields() {
        let valid = json!({
            "schema": PHOTONIC_POLICY_SCHEMA,
            "policy_epoch": 3,
            "allowed_tenants": ["tenant-alpha"],
            "allowed_data_classes": ["optical-telemetry"],
            "power_bound_mw": 250,
            "thermal_bound_c": 65,
            "allowed_ietf_profiles": ["ietf-204", "optical-lane"],
            "max_freshness_secs": 30,
            "revoked_device_ids": ["dev-revoked-01"]
        });
        let parsed = PhotonicPolicyRules::from_value(valid).expect("regras válidas");
        assert_eq!(parsed.policy_epoch, 3);
        assert_eq!(
            parsed.allowed_ietf_profiles,
            vec![
                PhotonicIetfProfile::Ietf204,
                PhotonicIetfProfile::OpticalLane
            ]
        );

        let unknown_field = json!({
            "schema": PHOTONIC_POLICY_SCHEMA,
            "policy_epoch": 3,
            "allowed_tenants": ["tenant-alpha"],
            "allowed_data_classes": ["optical-telemetry"],
            "power_bound_mw": 250,
            "thermal_bound_c": 65,
            "allowed_ietf_profiles": ["ietf-205"],
            "max_freshness_secs": 30,
            "unexpected": true
        });
        assert!(PhotonicPolicyRules::from_value(unknown_field).is_err());
    }

    fn sample_act() -> OpticalCandidateAct {
        OpticalCandidateAct {
            act_id: "act-1tbps-001".into(),
            act_type: OpticalActType::ActivateOpticalLink,
            package_id: "pkg-cpo-01".into(),
            chiplet_id: "chiplet-tfln-01".into(),
            lane_id: "lane-1tbps-0".into(),
            wavelength_nm: 1550,
            route: "fabric-east:pod-a->pod-b".into(),
            tenant: "tenant-alpha".into(),
            data_class: "confidential".into(),
            policy_epoch: 42,
            freshness_ns: 1_000_000,
            revocation_state: RevocationState::Active,
            nonce: "nonce-0001".into(),
            power_bound_mw: 250,
            thermal_bound_c: 75,
        }
    }

    #[test]
    fn optical_candidate_act_rejects_unknown_fields_and_missing_required_fields() {
        let raw_with_unknown = json!({
            "act_id": "act-1",
            "act_type": "ACTIVATE_OPTICAL_LINK",
            "package_id": "pkg-1",
            "chiplet_id": "chip-1",
            "lane_id": "lane-1",
            "wavelength_nm": 1550,
            "route": "r1",
            "tenant": "t1",
            "data_class": "internal",
            "policy_epoch": 1,
            "freshness_ns": 100,
            "revocation_state": "ACTIVE",
            "nonce": "n1",
            "power_bound_mw": 100,
            "thermal_bound_c": 65,
            "unexpected_field": true
        });
        assert!(serde_json::from_value::<OpticalCandidateAct>(raw_with_unknown).is_err());

        let mut act = sample_act();
        act.lane_id.clear();
        let err = act.validate_descriptor().unwrap_err();
        assert_eq!(
            err.code,
            PhotonicRejectionCode::RejectedIncompleteDescriptor
        );
    }

    #[test]
    fn route_commitment_is_deterministic_and_sensitive_to_binding_fields() {
        let act = sample_act();
        let c1 = act.route_commitment("wl-1550-ch0", "sw-port-12");
        let c2 = act.route_commitment("wl-1550-ch0", "sw-port-12");
        let c3 = act.route_commitment("wl-1550-ch1", "sw-port-12");
        assert_eq!(c1, c2);
        assert_ne!(c1, c3);
    }

    fn sample_snapshot(
        observed_at_ms: u64,
        pre_fec_ber_e12: u64,
        io_tag: &[u8],
    ) -> PhotonicTelemetrySnapshot {
        PhotonicTelemetrySnapshot {
            sequence: 1,
            port_id_hash: PhotonicTelemetrySnapshot::hash_port_id("cpo-0/port-1"),
            observed_at_ms,
            poll_interval_ms: DEFAULT_GNMI_POLL_INTERVAL_MS,
            tx_power_dbm_milli: -1_200,
            rx_power_dbm_milli: -2_400,
            temperature_mc: 42_500,
            pre_fec_ber_e12,
            io_fingerprint: Digest32::blake3(b"TEST:TAP:IO:v1\0", io_tag),
        }
    }

    #[test]
    fn unavailable_provider_fails_closed_without_snapshot() {
        let provider = UnavailablePhotonicProvider;
        assert!(!provider.is_healthy());
        assert_eq!(provider.latest_snapshot(), Ok(None));
    }

    #[test]
    fn stale_and_future_snapshots_are_rejected_fail_closed() {
        let policy = PhotonicVerificationPolicy::default();
        let stale = sample_snapshot(1_000, 1_000_000, b"frame-1");
        let err = stale
            .validate_freshness(1_000 + policy.max_staleness_ms + 1, &policy)
            .expect_err("snapshot obsoleto deve ser rejeitado");
        assert!(matches!(err, PhotonicEvidenceError::StaleTelemetry { .. }));

        let future = sample_snapshot(5_000, 1_000_000, b"frame-2");
        let skew_err = future
            .validate_freshness(4_999, &policy)
            .expect_err("timestamp futuro deve ser rejeitado");
        assert!(matches!(
            skew_err,
            PhotonicEvidenceError::FutureTimestampSkew { .. }
        ));
    }

    #[test]
    fn io_fingerprint_mismatch_and_zero_are_rejected_fail_closed() {
        let snap = sample_snapshot(1_000, 1_000_000, b"observed-io");
        let expected = Digest32::blake3(b"TEST:TAP:IO:v1\0", b"expected-io");
        let err = snap
            .verify_io_fingerprint(expected)
            .expect_err("fingerprint divergente deve ser rejeitado");
        assert!(matches!(
            err,
            PhotonicEvidenceError::IoFingerprintMismatch { .. }
        ));

        let zero_err = snap
            .verify_io_fingerprint(Digest32::ZERO)
            .expect_err("fingerprint zerado deve ser rejeitado");
        assert_eq!(zero_err, PhotonicEvidenceError::ZeroIoFingerprint);
    }

    #[test]
    fn prefec_ber_tripwire_classifies_l2_and_l3_ring6_escalations() {
        let policy = PhotonicVerificationPolicy::default();

        let l2_snap = sample_snapshot(1_000, DEFAULT_PREFEC_BER_L2_THRESHOLD_E12, b"io");
        let l2_err = l2_snap
            .check_prefec_ber_tripwire(&policy)
            .expect_err("pre-FEC BER >= limiar L2 deve disparar tripwire");
        assert_eq!(
            l2_err,
            PhotonicEvidenceError::PreFecBerTripwireTriggered {
                level: PhotonicEscalationLevel::L2Degraded,
                pre_fec_ber_e12: DEFAULT_PREFEC_BER_L2_THRESHOLD_E12,
                threshold_e12: DEFAULT_PREFEC_BER_L2_THRESHOLD_E12,
            }
        );
        assert_eq!(
            PhotonicEscalationLevel::L2Degraded.escalation_targets(),
            &["L2"]
        );

        let l3_snap = sample_snapshot(1_000, DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12, b"io");
        let l3_err = l3_snap
            .check_prefec_ber_tripwire(&policy)
            .expect_err("pre-FEC BER >= limiar L3/Ring6 deve disparar tripwire crítico");
        assert_eq!(
            l3_err,
            PhotonicEvidenceError::PreFecBerTripwireTriggered {
                level: PhotonicEscalationLevel::L3Ring6Quarantine,
                pre_fec_ber_e12: DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
                threshold_e12: DEFAULT_PREFEC_BER_L3_RING6_THRESHOLD_E12,
            }
        );
        assert_eq!(
            PhotonicEscalationLevel::L3Ring6Quarantine.escalation_targets(),
            &["L2", "L3", "Ring6"]
        );
    }

    #[test]
    fn snapshot_converts_deterministically_to_evidence_envelope() {
        let snap = sample_snapshot(1_000, 1_000_000, b"io-valid");
        let subject = Digest32::blake3(b"TEST:SUBJECT\0", b"tx-1");
        let env1 =
            snap.to_evidence_envelope(PHOTONIC_EVIDENCE_ENVELOPE_KIND, subject, None, vec![]);
        let env2 =
            snap.to_evidence_envelope(PHOTONIC_EVIDENCE_ENVELOPE_KIND, subject, None, vec![]);
        assert_eq!(env1, env2);
        assert_eq!(env1.kind, PHOTONIC_EVIDENCE_ENVELOPE_KIND);
        assert_eq!(env1.subject, subject);
        assert_eq!(env1.payload_digest, snap.object_digest());
    }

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
    fn gnmi_window_and_freshness_enforce_100ms_fail_closed() {
        let now_ns = 1_000_000_000u64;
        let valid = evidence_layer::GnmiTelemetrySample {
            window_ms: 100,
            pre_fec_ber: 1e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 100_000_000,
        };
        assert!(valid.validate_freshness(now_ns).is_ok());

        let oversized_window = evidence_layer::GnmiTelemetrySample {
            window_ms: 101,
            ..valid.clone()
        };
        assert_eq!(
            oversized_window
                .validate_freshness(now_ns)
                .unwrap_err()
                .code,
            REJECTED_TELEMETRY_MISSING
        );

        let zero_window = evidence_layer::GnmiTelemetrySample {
            window_ms: 0,
            ..valid.clone()
        };
        assert_eq!(
            zero_window.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );

        let stale = evidence_layer::GnmiTelemetrySample {
            sampled_at_ns: now_ns - 100_000_001,
            ..valid.clone()
        };
        assert_eq!(
            stale.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );

        let future = evidence_layer::GnmiTelemetrySample {
            sampled_at_ns: now_ns + 1,
            ..valid
        };
        assert_eq!(
            future.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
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

    #[test]
    fn prefec_ber_tripwire_classifies_nominal_l2_and_l3() {
        let nominal = evidence_layer::GnmiTelemetrySample {
            window_ms: 50,
            pre_fec_ber: 1e-5, // exatamente 1 década (10x) -> ainda no limite
            baseline_ber: 1e-6,
            sampled_at_ns: 1_000,
        };
        assert_eq!(nominal.evaluate_prefec_ber_tripwire().unwrap(), None);

        let l2 = evidence_layer::GnmiTelemetrySample {
            pre_fec_ber: 1.5e-5, // > 1 década/dia (15x) -> L2
            ..nominal.clone()
        };
        let (level, decades) = l2.evaluate_prefec_ber_tripwire().unwrap().unwrap();
        assert_eq!(level, Ring6EscalationLevel::L2);
        assert!(decades > 1.0 && decades <= 2.0);

        let l3 = evidence_layer::GnmiTelemetrySample {
            pre_fec_ber: 2e-4, // > 2 décadas/dia (200x) -> L3
            ..nominal
        };
        let (level, decades) = l3.evaluate_prefec_ber_tripwire().unwrap().unwrap();
        assert_eq!(level, Ring6EscalationLevel::L3);
        assert!(decades > 2.0);
    }

    #[test]
    fn optical_io_fingerprint_reconciliation_rejects_mismatch() {
        let egress = Digest32::blake3(b"test-egress", b"payload-a");
        let receipt = Digest32::blake3(b"test-receipt", b"receipt-a");
        let other = Digest32::blake3(b"test-egress", b"payload-b");

        let fp = evidence_layer::OpticalIoFingerprint {
            tap_id: "tap-sp-01".to_string(),
            egress_digest: egress,
            receipt_digest: receipt,
        };
        assert!(fp.verify_reconciliation(egress, receipt).is_ok());

        assert_eq!(
            fp.verify_reconciliation(other, receipt).unwrap_err().code,
            REJECTED_FINGERPRINT_MISMATCH
        );
        assert_eq!(
            fp.verify_reconciliation(egress, other).unwrap_err().code,
            REJECTED_FINGERPRINT_MISMATCH
        );

        let empty_tap = evidence_layer::OpticalIoFingerprint {
            tap_id: "   ".to_string(),
            ..fp
        };
        assert_eq!(
            empty_tap
                .verify_reconciliation(egress, receipt)
                .unwrap_err()
                .code,
            REJECTED_FINGERPRINT_MISMATCH
        );
    }

    #[test]
    fn photonic_evidence_envelope_is_deterministic_and_chained() {
        let subject = Digest32::blake3(b"subject", b"link-01");
        let policy = Digest32::blake3(b"policy", b"phot-i12");
        let parent = Digest32::blake3(b"parent", b"prev-record");
        let sample = evidence_layer::GnmiTelemetrySample {
            window_ms: 80,
            pre_fec_ber: 2e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: 500_000_000,
        };
        let fp = evidence_layer::OpticalIoFingerprint {
            tap_id: "tap-rj-02".to_string(),
            egress_digest: Digest32::blake3(b"egress", b"frame-1"),
            receipt_digest: Digest32::blake3(b"receipt", b"rcpt-1"),
        };

        let env_a =
            build_photonic_finality_envelope(subject, &sample, &fp, Some(policy), vec![parent]);
        let env_b =
            build_photonic_finality_envelope(subject, &sample, &fp, Some(policy), vec![parent]);
        assert_eq!(env_a, env_b);
        assert_eq!(env_a.kind, PHOTONIC_FINALITY_EVIDENCE_KIND);
        assert_eq!(env_a.causal_parents, vec![parent]);
    }

    #[test]
    fn gnmi_sample_enforces_100ms_cadence_and_prefec_ber_phot_i12_tripwire() {
        let mut sample = GnmiTelemetrySample {
            stream_id: "gnmi-cpo-01".into(),
            cadence_ms: 100,
            sampled_at_ns: 9_950_000_000,
            pre_fec_ber_e12: 20,
            baseline_ber_e12: 10,
            observation_window_secs: 86_400,
            tfln_bias_drift_mv: 2,
            measured_power_mw: 200,
            measured_temp_c: 60,
            hardware_fingerprint: Digest32::blake3(b"test", b"fp"),
        };
        sample.validate_freshness(10_000_000_000).unwrap();
        assert_eq!(sample.evaluate_prefec_ber_tripwire(), None);

        // Stale > 100 ms deve falhar fechado com REJECTED_TELEMETRY_MISSING.
        let stale_err = sample.validate_freshness(10_050_000_001).unwrap_err();
        assert_eq!(
            stale_err.code,
            PhotonicRejectionCode::RejectedTelemetryMissing
        );

        // 10x em 24h (1 década/dia) dispara L2.
        sample.pre_fec_ber_e12 = 100;
        assert_eq!(
            sample.evaluate_prefec_ber_tripwire(),
            Some(PhotonicDegradationTier::L2ControlledDegradation)
        );

        // 100x em 24h (2 décadas/dia) dispara L3 (quarentena).
        sample.pre_fec_ber_e12 = 1_000;
        assert_eq!(
            sample.evaluate_prefec_ber_tripwire(),
            Some(PhotonicDegradationTier::L3LinkQuarantine)
        );
    }
}

/// Contrato canônico `PhotonicH5BundleV1` para recibos fotônicos de *Execution Finality*
/// (Perfis IETF 204 / 205 / Optical-Lane), encadeamento Ring 6 de *bias drift* e
/// reconciliação de *fingerprints* de I/O em H5.
///
/// Este módulo define apenas o contrato de dados, as constantes de separação de domínio
/// e a derivação determinística de digests BLAKE3 sobre JSON canônico, sem depender de
/// estado mutável do runtime ou de `arkhe-kernel`.
pub mod h5_bundle {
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
}
