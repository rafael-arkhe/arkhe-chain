//! Tipos canônicos de política e recibos de execução fotônica (`arkhe.photonic.policy/1`).
//!
//! Define perfis IETF (`204`, `205` e `Optical-Lane`), estado de revogação,
//! regras declarativas de política (`PhotonicPolicyRules`) e o recibo canônico
//! (`PhotonicExecutionReceipt`) sujeito à validação fail-closed no kernel.

use crate::{CanonicalEncode, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::Value;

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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
}
