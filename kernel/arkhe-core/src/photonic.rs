//! Contrato fechado da Arquitetura de Governança Fotônica (AGF / IETF Execution Finality)
//! e camada de evidência fotônica fail-closed (V1/H5 + Ring 6, `PHOT-I12`).
//!
//! Define:
//! - Schema fechado [`OpticalCandidateAct`] com todos os 15 campos obrigatórios;
//! - [`ExecutionHandle`] com semântica estrita `SINGLE_USE` vinculada a `wavelength_id`,
//!   `switch_port`, `route` e `tenant`;
//! - [`FinalityReceipt`] contendo `policy_epoch`, `safety_plane_epoch` e `route_commitment`;
//! - Códigos fechados `REJECTED_*` ([`PhotonicRejectionCode`]);
//! - Interface [`PhotonicFinalitySink`] para acoplamento ao `ActionGate` (`ContainmentGate`),
//!   `SafetyPlane` e escalonamento `Ring 6` sem motor de decisão paralelo;
//! - Tipos canônicos para amostragem de telemetria gNMI (janela `<= 100 ms`),
//!   reconciliação de fingerprint de E/S óptico via network tap, tripwire de degradação
//!   `pre-FEC BER` (`> 1 década/dia` -> escalonamento `L2`/`L3` em Ring 6) e geração
//!   determinística de [`EvidenceEnvelope`] para ancoragem em log MMR V1/H5.

use crate::canonical::{self, encode_value};
use crate::evidence::EvidenceEnvelope;
use crate::{CanonicalEncode, Digest32};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt;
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
    pub fn link_degradation(detail: impl Into<String>, escalation: Ring6EscalationEvent) -> Self {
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

/// Provedor de evidências fotônicas (telemetria gNMI 100 ms e fingerprint óptico via network tap).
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
    fn gnmi_window_and_freshness_enforce_100ms_fail_closed() {
        let now_ns = 1_000_000_000u64;
        let valid = GnmiTelemetrySample {
            window_ms: 100,
            pre_fec_ber: 1e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: now_ns - 100_000_000,
        };
        assert!(valid.validate_freshness(now_ns).is_ok());

        let oversized_window = GnmiTelemetrySample {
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

        let zero_window = GnmiTelemetrySample {
            window_ms: 0,
            ..valid.clone()
        };
        assert_eq!(
            zero_window.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );

        let stale = GnmiTelemetrySample {
            sampled_at_ns: now_ns - 100_000_001,
            ..valid.clone()
        };
        assert_eq!(
            stale.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );

        let future = GnmiTelemetrySample {
            sampled_at_ns: now_ns + 1,
            ..valid
        };
        assert_eq!(
            future.validate_freshness(now_ns).unwrap_err().code,
            REJECTED_TELEMETRY_MISSING
        );
    }

    #[test]
    fn prefec_ber_tripwire_classifies_nominal_l2_and_l3() {
        let nominal = GnmiTelemetrySample {
            window_ms: 50,
            pre_fec_ber: 1e-5, // exatamente 1 década (10x) -> ainda no limite
            baseline_ber: 1e-6,
            sampled_at_ns: 1_000,
        };
        assert_eq!(nominal.evaluate_prefec_ber_tripwire().unwrap(), None);

        let l2 = GnmiTelemetrySample {
            pre_fec_ber: 1.5e-5, // > 1 década/dia (15x) -> L2
            ..nominal.clone()
        };
        let (level, decades) = l2.evaluate_prefec_ber_tripwire().unwrap().unwrap();
        assert_eq!(level, Ring6EscalationLevel::L2);
        assert!(decades > 1.0 && decades <= 2.0);

        let l3 = GnmiTelemetrySample {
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

        let fp = OpticalIoFingerprint {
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

        let empty_tap = OpticalIoFingerprint {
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
        let sample = GnmiTelemetrySample {
            window_ms: 80,
            pre_fec_ber: 2e-6,
            baseline_ber: 1e-6,
            sampled_at_ns: 500_000_000,
        };
        let fp = OpticalIoFingerprint {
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
}
