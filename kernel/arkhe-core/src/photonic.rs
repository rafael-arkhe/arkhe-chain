//! Contrato fechado da Arquitetura de Governança Fotônica (AGF / IETF Execution Finality),
//! tipos canônicos de política e recibos de execução fotônica (`arkhe.photonic.policy/1`)
//! e esquema canônico único `PhotonicH5BundleV1` (`arkhe-photonic-h5-bundle/v1`) para auditoria
//! `H5` + `Ring 6`, além da camada de evidência fotônica fail-closed (V1/H5 + Ring 6, `PHOT-I12`).
//!
//! Define:
//! - Schema fechado [`OpticalCandidateAct`] com todos os 16 campos obrigatórios;
//! - [`ExecutionHandle`] com semântica estrita `SINGLE_USE` vinculada a `wavelength_id`,
//!   `switch_port`, `route` e `tenant`;
//! - [`FinalityReceipt`] contendo `policy_epoch`, `safety_plane_epoch` e `route_commitment`;
//! - Códigos fechados `REJECTED_*` ([`PhotonicRejectionCode`]);
//! - Interface [`PhotonicFinalitySink`] para acoplamento ao `ActionGate` (`ContainmentGate`),
//!   `SafetyPlane` e escalonamento `Ring 6` sem motor de decisão paralelo;
//! - Perfis IETF (`IETF-204`, `IETF-205` e `Optical-Lane-Activation`), estado de revogação
//!   unificado ([`RevocationState`]) e regras declarativas de política ([`PhotonicPolicyRules`])
//!   para validação fail-closed via `SignedPolicyBundle` acoplado ao `ContainmentGate`;
//! - Contrato canônico único [`PhotonicH5BundleV1`] (`arkhe-photonic-h5-bundle/v1`, AKG-CBOR-v1 +
//!   BLAKE3 com separadores `AKG:PHOTONIC:*` + Ed25519, gNMI `<= 100 ms` e tripwire `PHOT-I12`)
//!   para auditoria pelo verificador externo TCB `verification/crates/photonic-h5-verifier`;
//! - Contrato canônico único [`PhotonicEvidenceProvider`] com [`GnmiTelemetrySample`]
//!   (`<= 100 ms`, `u64` `pre_fec_ber_e12` sem ponto flutuante) e [`OpticalIoFingerprint`]
//!   para reconciliação fail-closed em `ContainmentGate::authorize_photonic_act_with_evidence`.

use crate::canonical::encode_value;
use crate::evidence::EvidenceEnvelope;
use crate::{CanonicalEncode, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt;
use thiserror::Error;

/// Identificador de schema dedicado para políticas fotônicas assinadas.
pub const PHOTONIC_POLICY_SCHEMA: &str = "arkhe.photonic.policy/1";

/// Perfis IETF suportados para execução fotônica governada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PhotonicIetfProfile {
    /// Perfil IETF 204: resintonização de comprimento de onda (*wavelength retune*).
    #[serde(rename = "IETF-204", alias = "ietf-204")]
    Ietf204WavelengthRetune,
    /// Perfil IETF 205: egresso tensorial óptico (*optical tensor egress*).
    #[serde(rename = "IETF-205", alias = "ietf-205")]
    Ietf205OpticalTensorEgress,
    /// Perfil Optical-Lane Activation: ativação de lane óptica com limites térmicos e de potência.
    #[serde(rename = "Optical-Lane-Activation", alias = "optical-lane")]
    OpticalLaneActivation,
}

impl PhotonicIetfProfile {
    /// Retorna o identificador textual canônico do perfil IETF para recibos e bundles `H5`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ietf204WavelengthRetune => "IETF-204",
            Self::Ietf205OpticalTensorEgress => "IETF-205",
            Self::OpticalLaneActivation => "Optical-Lane-Activation",
        }
    }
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

/// Schema canônico do veredito JSON emitido pelo verificador externo `photonic-h5-verifier`.
pub const PHOTONIC_H5_VERDICT_SCHEMA: &str = "arkhe-photonic-h5-verification-verdict/v1";

/// Cadência máxima obrigatória de streaming gNMI (100 ms).
pub const GNMI_TELEMETRY_CADENCE_MS: u64 = 100;

/// Idade máxima permitida para a última amostra gNMI (100 ms em nanossegundos).
pub const GNMI_MAX_AGE_NS: u64 = 100_000_000;

/// Teto máximo canônico de idade para `OpticalCandidateAct::freshness_ns` (`5 s` em nanossegundos).
///
/// Tanto o `ContainmentGate` quanto os verificadores externos devem exigir de forma fail-closed:
/// `0 <= observed_at_now_ns - freshness_ns <= max_freshness_window_ns <= MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS`.
pub const MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS: u64 = 5_000_000_000;

/// Teto máximo canônico de idade do descritor em segundos (`5 s`), equivalente a
/// [`MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS`] para bundles que utilizam timestamps Unix em segundos.
pub const MAX_DESCRIPTOR_FRESHNESS_WINDOW_SECS: u64 =
    MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS / 1_000_000_000;
/// Segundos em 24 horas para normalização determinística de `PHOT-I12` (`pre-FEC BER`).
pub const PHOT_I12_SECONDS_PER_DAY: u128 = 86_400;

/// Teto máximo padrão de entradas no cache anti-replay fotônico (`handle_id` e `nonce`) por `policy_epoch`.
pub const MAX_PHOTONIC_REPLAY_ENTRIES: usize = 16_384;

/// Teto máximo padrão de registros de evidência fotônica `V1`/`H5` retidos em memória no `ContainmentGate`.
pub const MAX_PHOTONIC_EVIDENCE_RECORDS: usize = 4_096;

/// Teto máximo padrão de escalonamentos Ring 6 fotônicos retidos em memória no `ContainmentGate`.
pub const MAX_PHOTONIC_RING6_ESCALATIONS: usize = 1_024;

/// Caminho canônico de escalonamento para desvios TFLN em Ring 6 (nunca ajuste silencioso).
pub const RING6_PHOTONIC_ESCALATION_PATH: &str = "L4 -> RING 6 (R1-R9)";

/// Caminho canônico de escalonamento de degradação `PHOT-I12` (`L2`/`L3`) em Ring 6.
pub const RING6_PHOTONIC_L2_L3_ESCALATION_PATH: &str = "L2/L3 -> RING 6 (R1-R9)";

/// Rota canônica de reconciliação de evidência fotônica `V1`/`H5`.
pub const PHOTONIC_V1_H5_RECONCILIATION_ROUTE: &str = "FS -> R6 -> H5 + L5 + V1";

/// Semântica canônica de uso único do [`ExecutionHandle`] (`PHOT-I4` / `PHOT-G4`).
///
/// Invariante anti-TOCTOU obrigatória: o `ContainmentGate` deve reservar atomicamente
/// `(handle_id, nonce)` sob lock exclusivo **antes** de `SafetyPlane::pre_dispatch` e
/// `PhotonicFinalitySink::commit_execution`. O rollback da reserva só é permitido caso ocorra
/// falha ou cancelamento **antes** de `commit_execution` ser invocado; uma vez iniciada a
/// atuação física no sink, o consumo permanece irreversível.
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
pub const REJECTED_DATA_CLASS_NOT_ALLOWED: &str = "REJECTED_DATA_CLASS_NOT_ALLOWED";
pub const REJECTED_IETF_PROFILE_NOT_ALLOWED: &str = "REJECTED_IETF_PROFILE_NOT_ALLOWED";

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
    RejectedDataClassNotAllowed,
    RejectedIetfProfileNotAllowed,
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
            Self::RejectedDataClassNotAllowed => REJECTED_DATA_CLASS_NOT_ALLOWED,
            Self::RejectedIetfProfileNotAllowed => REJECTED_IETF_PROFILE_NOT_ALLOWED,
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
    pub allowed_tenants: BTreeSet<String>,
    /// Allowlist de classes de dados autorizadas pela política fotônica.
    pub allowed_data_classes: BTreeSet<String>,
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
    pub revoked_device_ids: BTreeSet<String>,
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

/// Semântica fechada de uso do [`ExecutionHandle`] (`PHOT-I4` / `PHOT-G4`).
///
/// Impõe reserva atômica pré-commit de `handle_id` e `nonce` antes de qualquer `.await`
/// de segurança (`SafetyPlane::pre_dispatch`) ou atuação (`PhotonicFinalitySink::commit_execution`),
/// vedando janelas TOCTOU em execuções concorrentes e proibindo rollback pós-atuação.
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

/// Schema fechado `OpticalCandidateAct` com todos os 16 campos obrigatórios (incluindo `ietf_profile`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpticalCandidateAct {
    pub act_id: String,
    pub act_type: OpticalActType,
    pub ietf_profile: PhotonicIetfProfile,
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
            "ietf_profile": self.ietf_profile.as_str(),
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
            ietf_profile: self.ietf_profile,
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
            ietf_profile: self.ietf_profile,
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
    pub allowed_data_classes: BTreeSet<String>,
    pub allowed_ietf_profiles: Vec<PhotonicIetfProfile>,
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

/// Pacote JSON canônico único `H5` (`arkhe-photonic-h5-bundle/v1`) de finalidade fotônica
/// verificado exclusivamente pelo verificador externo TCB `verification/crates/photonic-h5-verifier`
/// (sem importar `PhotonicFinalitySink`, `arkhe-core` ou `arkhe-kernel`).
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
                PhotonicIetfProfile::Ietf204WavelengthRetune,
                PhotonicIetfProfile::OpticalLaneActivation,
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

    #[test]
    fn photonic_policy_rules_btreeset_preserves_canonical_sorted_json() {
        let unsorted = json!({
            "schema": PHOTONIC_POLICY_SCHEMA,
            "policy_epoch": 5,
            "allowed_tenants": ["tenant-zeta", "tenant-alpha", "tenant-alpha"],
            "allowed_data_classes": ["tensor-egress", "confidential"],
            "power_bound_mw": 300,
            "thermal_bound_c": 70,
            "allowed_ietf_profiles": ["IETF-205"],
            "max_freshness_secs": 10,
            "revoked_device_ids": ["dev-z", "dev-a", "dev-z"]
        });
        let parsed = PhotonicPolicyRules::from_value(unsorted).expect("regras válidas");
        assert!(parsed.allowed_tenants.contains("tenant-alpha"));
        assert!(parsed.allowed_tenants.contains("tenant-zeta"));
        assert!(parsed.allowed_data_classes.contains("confidential"));
        assert!(parsed.revoked_device_ids.contains("dev-a"));

        let serialized = serde_json::to_value(&parsed).expect("serializar PhotonicPolicyRules");
        assert_eq!(
            serialized["allowed_tenants"],
            json!(["tenant-alpha", "tenant-zeta"])
        );
        assert_eq!(
            serialized["allowed_data_classes"],
            json!(["confidential", "tensor-egress"])
        );
        assert_eq!(serialized["revoked_device_ids"], json!(["dev-a", "dev-z"]));
    }

    fn sample_act() -> OpticalCandidateAct {
        OpticalCandidateAct {
            act_id: "act-1tbps-001".into(),
            act_type: OpticalActType::ActivateOpticalLink,
            ietf_profile: PhotonicIetfProfile::OpticalLaneActivation,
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
            "ietf_profile": "Optical-Lane-Activation",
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

    #[test]
    fn photonic_ietf_profile_serde_matches_canonical_str() {
        for (profile, expected) in [
            (PhotonicIetfProfile::Ietf204WavelengthRetune, "IETF-204"),
            (PhotonicIetfProfile::Ietf205OpticalTensorEgress, "IETF-205"),
            (
                PhotonicIetfProfile::OpticalLaneActivation,
                "Optical-Lane-Activation",
            ),
        ] {
            assert_eq!(profile.as_str(), expected);
            let serialized = serde_json::to_string(&profile).expect("serialize profile");
            assert_eq!(serialized, format!("\"{expected}\""));
        }
    }

    #[test]
    fn photonic_h5_bundle_canonical_contract_reference_vector() {
        let act = OpticalCandidateAct {
            act_id: "act-ref-vector-001".to_string(),
            act_type: OpticalActType::ActivateOpticalLink,
            ietf_profile: PhotonicIetfProfile::OpticalLaneActivation,
            package_id: "pkg-cpo-01".to_string(),
            chiplet_id: "chiplet-tfln-01".to_string(),
            lane_id: "lane-1tbps-0".to_string(),
            wavelength_nm: 1550,
            route: "fabric-east:pod-a->pod-b".to_string(),
            tenant: "tenant-alpha".to_string(),
            data_class: "confidential".to_string(),
            policy_epoch: 12,
            freshness_ns: 9_950_000_000,
            revocation_state: RevocationState::Active,
            nonce: "nonce-ref-vector-0001".to_string(),
            power_bound_mw: 280,
            thermal_bound_c: 72,
        };
        let act_digest = act.digest();
        let route_commitment = act.route_commitment("wl-1550-ch0", "ocs-port-04");
        let receipt = FinalityReceipt {
            act_id: act.act_id.clone(),
            handle_id: "hdl-single-use-000001".to_string(),
            policy_epoch: 12,
            safety_plane_epoch: 7,
            route_commitment,
            wavelength_id: "wl-1550-ch0".to_string(),
            switch_port: "ocs-port-04".to_string(),
            route: act.route.clone(),
            tenant: act.tenant.clone(),
            issued_at_ns: 10_000_000_000,
        };
        let receipt_digest = receipt.digest();
        let sample = GnmiTelemetrySample {
            stream_id: "gnmi-stream-cpo-01".to_string(),
            cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
            sampled_at_ns: 9_975_000_000,
            pre_fec_ber_e12: 12,
            baseline_ber_e12: 10,
            observation_window_secs: 86_400,
            tfln_bias_drift_mv: 4,
            measured_power_mw: 250,
            measured_temp_c: 64,
            hardware_fingerprint: Digest32::blake3(
                b"test:photonic:hw-fp",
                b"cpo-package-01:tfln-chiplet-01",
            ),
        };
        sample
            .validate_freshness(10_000_000_000)
            .expect("amostra gNMI dentro de 100 ms deve ser válida");
        assert_eq!(sample.evaluate_prefec_ber_tripwire(), None);

        let bundle = PhotonicH5BundleV1 {
            schema: PHOTONIC_H5_BUNDLE_SCHEMA.to_string(),
            profile: act.ietf_profile.as_str().to_string(),
            descriptor: act.clone(),
            finality_receipt: PhotonicH5ReceiptView {
                act_id: receipt.act_id.clone(),
                handle_id: receipt.handle_id.clone(),
                policy_epoch: receipt.policy_epoch,
                safety_plane_epoch: receipt.safety_plane_epoch,
                route_commitment_hex: route_commitment.to_hex(),
                wavelength_id: receipt.wavelength_id.clone(),
                switch_port: receipt.switch_port.clone(),
                route: receipt.route.clone(),
                tenant: receipt.tenant.clone(),
                issued_at_ns: receipt.issued_at_ns,
            },
            gnmi_evidence: PhotonicH5GnmiView {
                stream_id: sample.stream_id.clone(),
                cadence_ms: sample.cadence_ms,
                sampled_at_ns: sample.sampled_at_ns,
                observed_at_now_ns: 10_000_000_000,
                pre_fec_ber_e12: sample.pre_fec_ber_e12,
                baseline_ber_e12: sample.baseline_ber_e12,
                observation_window_secs: sample.observation_window_secs,
                tfln_bias_drift_mv: sample.tfln_bias_drift_mv,
                max_tfln_bias_drift_mv: 15,
                measured_power_mw: sample.measured_power_mw,
                measured_temp_c: sample.measured_temp_c,
                hardware_fingerprint_hex: sample.hardware_fingerprint.to_hex(),
                sample_digest_hex: sample.digest().to_hex(),
            },
            io_fingerprint: PhotonicH5IoFingerprintView {
                tap_id: "optical-tap-east-04".to_string(),
                route: act.route.clone(),
                tenant: act.tenant.clone(),
                wavelength_id: receipt.wavelength_id.clone(),
                switch_port: receipt.switch_port.clone(),
                egress_digest_hex: OpticalIoFingerprint::expected_egress_digest(
                    &act.route,
                    &act.tenant,
                    &receipt.wavelength_id,
                    &receipt.switch_port,
                )
                .to_hex(),
                receipt_digest_hex: receipt_digest.to_hex(),
                captured_at_ns: 10_000_000_000,
                fingerprint_digest_hex: "11".repeat(32),
            },
            ring6_chain: PhotonicH5Ring6ChainView {
                escalation_path: RING6_PHOTONIC_ESCALATION_PATH.to_string(),
                reconciliation_route: PHOTONIC_V1_H5_RECONCILIATION_ROUTE.to_string(),
                verdict: "admitted".to_string(),
                prefec_ber_status: "NOMINAL".to_string(),
                bias_drift_status: "NOMINAL".to_string(),
                policy_epoch: 12,
                safety_plane_epoch: 7,
                chain_digest_hex: "22".repeat(32),
            },
            v1_envelope: PhotonicH5V1EnvelopeView {
                record_hash_hex: "33".repeat(32),
                kind: "photonic.finality.v1_h5".to_string(),
                subject_hex: act_digest.to_hex(),
                payload_digest_hex: "44".repeat(32),
                policy_digest_hex: "55".repeat(32),
                causal_parents_hex: vec![
                    sample.digest().to_hex(),
                    receipt_digest.to_hex(),
                    "11".repeat(32),
                ],
            },
            mmr_leaf_index: 0,
            mmr_root_hex: "66".repeat(32),
            h5_root_hex: "77".repeat(32),
            act_digest_hex: act_digest.to_hex(),
            receipt_digest_hex: receipt_digest.to_hex(),
            bundle_digest_hex: String::new(),
            public_key_hex: "88".repeat(32),
            signature_hex: String::new(),
        };

        let digest_a = bundle.compute_bundle_digest();
        let digest_b = Digest32::blake3(PHOTONIC_H5_BUNDLE_DOMAIN, &bundle.canonical_bytes());
        assert_eq!(digest_a, digest_b);
        assert_ne!(digest_a, Digest32::ZERO);

        // Campos desconhecidos no contrato fechado devem falhar fechado na desserialização.
        let mut raw = serde_json::to_value(&bundle).expect("serializar PhotonicH5BundleV1");
        raw.as_object_mut()
            .unwrap()
            .insert("unknown_field".to_string(), json!(true));
        assert!(serde_json::from_value::<PhotonicH5BundleV1>(raw).is_err());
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
