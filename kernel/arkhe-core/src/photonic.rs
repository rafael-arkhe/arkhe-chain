//! Contrato fechado da Arquitetura de Governança Fotônica (AGF / IETF Execution Finality)
//! e esquema canônico `PhotonicH5BundleV1` para recibos fotônicos encadeados em `H5` + `Ring 6`.
//!
//! Define:
//! - Schema fechado [`OpticalCandidateAct`] com todos os 15 campos obrigatórios;
//! - [`ExecutionHandle`] com semântica estrita `SINGLE_USE` vinculada a `wavelength_id`,
//!   `switch_port`, `route` e `tenant`;
//! - [`FinalityReceipt`] contendo `policy_epoch`, `safety_plane_epoch` e `route_commitment`;
//! - Códigos fechados `REJECTED_*` ([`PhotonicRejectionCode`]);
//! - Interface [`PhotonicFinalitySink`] para acoplamento ao `ActionGate` (`ContainmentGate`),
//!   `SafetyPlane` e escalonamento `Ring 6` sem motor de decisão paralelo;
//! - Contrato de exportação [`PhotonicH5BundleV1`] (Perfis IETF 204, IETF 205 e OpticalLane),
//!   domínios criptográficos e serialização JSON canônica determinística para auditoria
//!   por verificadores externos independentes.

use crate::canonical::encode_value;
use crate::{CanonicalEncode, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Domínio criptográfico canônico do [`OpticalCandidateAct`].
pub const OPTICAL_CANDIDATE_ACT_DOMAIN: &[u8] = b"AKG:PHOTONIC:CANDIDATE_ACT:v1\0";

/// Domínio criptográfico canônico para cálculo do `route_commitment`.
pub const PHOTONIC_ROUTE_COMMITMENT_DOMAIN: &[u8] = b"AKG:PHOTONIC:ROUTE_COMMITMENT:v1\0";

/// Domínio criptográfico canônico do [`ExecutionHandle`].
pub const PHOTONIC_EXECUTION_HANDLE_DOMAIN: &[u8] = b"AKG:PHOTONIC:EXECUTION_HANDLE:v1\0";

/// Domínio criptográfico canônico do [`FinalityReceipt`].
pub const PHOTONIC_FINALITY_RECEIPT_DOMAIN: &[u8] = b"AKG:PHOTONIC:FINALITY_RECEIPT:v1\0";

/// Caminho canônico de escalonamento para desvios TFLN em Ring 6 (nunca ajuste silencioso).
pub const RING6_PHOTONIC_ESCALATION_PATH: &str = "L4 -> RING 6 (R1-R9)";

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

impl std::fmt::Display for PhotonicRejectionCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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
}

impl OpticalActType {
    /// Nome canônico do tipo de ato óptico.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActivateOpticalLink => "ACTIVATE_OPTICAL_LINK",
            Self::ReconfigureOpticalRoute => "RECONFIGURE_OPTICAL_ROUTE",
            Self::DeactivateOpticalLink => "DEACTIVATE_OPTICAL_LINK",
            Self::Ring6BiasDriftEscalation => "RING6_BIAS_DRIFT_ESCALATION",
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
    /// Novo `Candidate Act` registrado em Ring 6 quando um desvio TFLN exige escalonamento explícito.
    pub ring6_escalation: Option<Box<OpticalCandidateAct>>,
}

impl PhotonicFinalityError {
    /// Constrói um erro determinístico sem escalonamento Ring 6.
    pub fn new(code: PhotonicRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            ring6_escalation: None,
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
        }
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
// Esquema canônico PhotonicH5BundleV1 para verificação externa offline H5/Ring 6
// ---------------------------------------------------------------------------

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
