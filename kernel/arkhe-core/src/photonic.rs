//! Contrato fechado da Arquitetura de Governança Fotônica (AGF / IETF Execution Finality).
//!
//! Define:
//! - Schema fechado [`OpticalCandidateAct`] com todos os 15 campos obrigatórios;
//! - [`ExecutionHandle`] com semântica estrita `SINGLE_USE` vinculada a `wavelength_id`,
//!   `switch_port`, `route` e `tenant`;
//! - [`FinalityReceipt`] contendo `policy_epoch`, `safety_plane_epoch` e `route_commitment`;
//! - Códigos fechados `REJECTED_*` ([`PhotonicRejectionCode`]);
//! - Interface [`PhotonicFinalitySink`] para acoplamento ao `ActionGate` (`ContainmentGate`),
//!   `SafetyPlane` e escalonamento `Ring 6` sem motor de decisão paralelo.

use crate::canonical::encode_value;
use crate::{CanonicalEncode, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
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
