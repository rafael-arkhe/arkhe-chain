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
use crate::evidence::EvidenceEnvelope;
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
pub trait PhotonicEvidenceProvider: Send + Sync {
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

impl PhotonicEvidenceProvider for UnavailablePhotonicProvider {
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
}
