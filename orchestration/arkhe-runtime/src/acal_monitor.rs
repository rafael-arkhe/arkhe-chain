//! Serviço observacional dedicado para o ciclo de vida ACAL (`AcalMonitorService`).
//!
//! Encapsula o estado atencional e metacognitivo (`MetacognitiveGate`, `step_index`,
//! `previous_focus` e último relatório ingerido) sob um `Mutex`, operando em modo
//! estritamente observacional e fail-closed sem qualquer autoridade de execução ou
//! autorização fora de `ContainmentGate`.

use std::sync::Mutex;

#[cfg(feature = "cognition-full")]
use arkhe_cognition_bridge::TelemetryInput;
use arkhe_cognition_bridge::{
    AcalBridgeIngestReport, AcalProvenance, AcalSchemaError, AcalTelemetryIpc, CognitiveProposal,
};
#[cfg(feature = "cognition-full")]
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
use arkhe_federation_proto::{
    validate_acal_tau_discipline, AcalEpistemicAttestation,
};
use serde::{Deserialize, Serialize};

#[cfg(feature = "cognition-full")]
use arkhe_metacognition::{AttentionSchemaSelfModel, BroadcastToMetacognition, MetacognitiveGate};

#[cfg(feature = "cognition-full")]
use crate::cognition_bridge::{
    ingest_acal_into_gate, observe_proposal_with_acal, AcalMonitoringObservation,
};

/// Snapshot observacional serializável do estado atual do `AcalMonitorService`.
///
/// Não confere autoridade de autorização nem altera decisões do `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AcalMonitorSnapshot {
    /// Índice sequencial de passos observados pelo serviço.
    pub step_index: u64,
    /// Digest hexadecimal do último foco atencional observado, se houver.
    pub previous_focus: Option<String>,
    /// Total de avaliações monitoradas pelo serviço desde a inicialização.
    pub monitored_evaluations: u64,
    /// Último relatório ACAL ingerido via envelope `acal-ipc/v2`.
    pub last_report: Option<AcalBridgeIngestReport>,
    /// Último nível de ruído derivado observado no monitor local.
    pub last_derived_noise_level: Option<f64>,
    /// Último rótulo epistemológico (`τ`) observado no monitor local.
    pub last_tau_label: Option<String>,
    /// Indica se o Attention Schema (AST) está ativo.
    pub schema_active: bool,
    /// Indica se o Self-Model de Processos está ativo.
    pub process_model_active: bool,
    /// Indica se o canal de broadcast global (GWT) está ativo.
    pub broadcast_active: bool,
    /// Indica se o monitor metacognitivo (HOT) está ativo.
    pub metacognition_active: bool,
    /// Declaração explícita de autoridade exclusivamente observacional.
    pub monitoring_authority: String,
}

/// Contrato observacional ablatável para o serviço de monitoramento ACAL.
///
/// Expõe os quatro hooks explícitos de lesão (`lesion_metacognition`,
/// `lesion_broadcast`, `lesion_attention_schema` e `lesion_process_self_model`),
/// ingestão fail-closed de envelopes `acal-ipc/v2` e leitura de snapshot.
pub trait AcalMonitor: Send + Sync {
    /// Valida e ingere telemetria ACAL (`acal-ipc/v2`) em modo fail-closed.
    /// Em caso de erro, nenhum estado interno pode ser mutado.
    fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError>;

    /// Lê o snapshot observacional corrente do monitor ACAL.
    fn snapshot(&self) -> AcalMonitorSnapshot;

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    fn lesion_metacognition(&self) -> bool;

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    fn lesion_broadcast(&self) -> bool;

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    fn lesion_attention_schema(&self) -> bool;

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    fn lesion_process_self_model(&self) -> bool;

    /// Emite a atestação epistêmica ACAL (`AcalEpistemicAttestation`) derivada do estado corrente.
    fn epistemic_attestation(&self) -> AcalEpistemicAttestation {
        let snap = self.snapshot();
        attestation_from_snapshot(&snap)
    }

    /// Valida em modo fail-closed se o estado ACAL corrente autoriza a emissão de `AuthorityToken`.
    ///
    /// Rejeita qualquer módulo ablatável lesionado (`!ablation_integrity_ok`), violação de
    /// disciplina `τ` (`CONFIRMADO` sem `hardware_attested`) ou alegação textual de consciência fenomenal.
    fn verify_authority_eligibility(&self) -> Result<AcalEpistemicAttestation, String> {
        let attestation = self.epistemic_attestation();
        verify_acal_attestation_for_authority(&attestation)?;
        Ok(attestation)
    }
}

/// Deriva uma [`AcalEpistemicAttestation`] canônica a partir de um [`AcalMonitorSnapshot`].
#[must_use]
pub fn attestation_from_snapshot(snap: &AcalMonitorSnapshot) -> AcalEpistemicAttestation {
    let local_modules_ok = snap.schema_active
        && snap.process_model_active
        && snap.broadcast_active
        && snap.metacognition_active;

    if let Some(report) = snap.last_report.as_ref() {
        let attestation_digest = match &report.provenance {
            AcalProvenance::HardwareAttested { attestation_digest } => {
                hex::decode(attestation_digest.trim())
                    .unwrap_or_else(|_| attestation_digest.as_bytes().to_vec())
            }
            AcalProvenance::InMemorySimulation => Vec::new(),
        };
        let calibration_error_e6 =
            u64::from(report.actual_focus_share_bps.abs_diff(report.reported_focus_share_bps))
                .saturating_mul(100);
        AcalEpistemicAttestation {
            tau_label: report.tau_status.as_str().to_string(),
            provenance: report.provenance.as_str().to_string(),
            ablation_integrity_ok: local_modules_ok
                && report.schema_active
                && report.process_model_active
                && report.broadcast_attended,
            calibration_error_e6,
            attestation_digest,
        }
    } else {
        let tau_label = snap
            .last_tau_label
            .clone()
            .unwrap_or_else(|| "DERIVADO".to_string());
        let calibration_error_e6 = snap
            .last_derived_noise_level
            .map(|n| (n.clamp(0.0, 1.0) * 1_000_000.0) as u64)
            .unwrap_or(0);
        AcalEpistemicAttestation {
            tau_label,
            provenance: "in_memory_simulation".to_string(),
            ablation_integrity_ok: local_modules_ok,
            calibration_error_e6,
            attestation_digest: Vec::new(),
        }
    }
}

/// Valida uma [`AcalEpistemicAttestation`] em modo fail-closed para emissão de `AuthorityToken`.
pub fn verify_acal_attestation_for_authority(
    attestation: &AcalEpistemicAttestation,
) -> Result<(), String> {
    validate_acal_tau_discipline(attestation).map_err(|e| e.to_string())?;
    if !attestation.ablation_integrity_ok {
        return Err(
            "ACAL ablation integrity violated (ablation_integrity_ok=false): AuthorityToken emission blocked fail-closed"
                .into(),
        );
    }
    Ok(())
}

/// Estado interno protegido por `Mutex` no `AcalMonitorService`.
#[derive(Debug)]
pub(crate) struct AcalMonitorState {
    #[cfg(feature = "cognition-full")]
    pub(crate) gate: MetacognitiveGate,
    pub(crate) step_index: u64,
    pub(crate) previous_focus: Option<Digest32>,
    pub(crate) monitored_evaluations: u64,
    pub(crate) last_report: Option<AcalBridgeIngestReport>,
    pub(crate) last_derived_noise_level: Option<f64>,
    pub(crate) last_tau_label: Option<String>,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) schema_active: bool,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) process_model_active: bool,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) broadcast_active: bool,
    #[cfg(not(feature = "cognition-full"))]
    pub(crate) metacognition_active: bool,
}

#[allow(clippy::derivable_impls)]
impl Default for AcalMonitorState {
    fn default() -> Self {
        Self {
            #[cfg(feature = "cognition-full")]
            gate: MetacognitiveGate::default(),
            step_index: 0,
            previous_focus: None,
            monitored_evaluations: 0,
            last_report: None,
            last_derived_noise_level: None,
            last_tau_label: None,
            #[cfg(not(feature = "cognition-full"))]
            schema_active: true,
            #[cfg(not(feature = "cognition-full"))]
            process_model_active: true,
            #[cfg(not(feature = "cognition-full"))]
            broadcast_active: true,
            #[cfg(not(feature = "cognition-full"))]
            metacognition_active: true,
        }
    }
}

/// Serviço thread-safe responsável por manter o estado observacional ACAL entre
/// requisições HTTP e avaliações assíncronas do runtime.
#[derive(Debug, Default)]
pub struct AcalMonitorService {
    pub(crate) state: Mutex<AcalMonitorState>,
}

impl AcalMonitorService {
    /// Cria uma nova instância limpa do serviço de monitoramento ACAL.
    pub fn new() -> Self {
        Self::default()
    }

    /// Valida e ingere um envelope `acal-ipc/v2` em modo fail-closed.
    ///
    /// Qualquer violação de versão (`acal-ipc/v1`), proveniência ou rótulo `τ`
    /// é rejeitada antes de adquirir o `Mutex` ou mutar o estado interno.
    pub fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        // Validação fail-closed antes de qualquer aquisição de lock ou mutação de estado.
        telemetry.validate()?;

        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        let report = ingest_acal_into_gate(&mut guard.gate, telemetry)?;
        #[cfg(not(feature = "cognition-full"))]
        let report = AcalBridgeIngestReport {
            provenance: telemetry.provenance.clone(),
            tau_status: telemetry.tau_status,
            modeling_scope: if guard.schema_active && guard.process_model_active {
                telemetry.modeling_scope.clone()
            } else {
                "StaticParametersOnly".into()
            },
            broadcast_attended: guard.broadcast_active
                && telemetry.broadcast_event.broadcast_active,
            effective_noise: telemetry.broadcast_event.effective_noise,
            calibrated_confidence_bps: if guard.metacognition_active {
                telemetry.broadcast_event.calibrated_confidence_bps
            } else {
                None
            },
            exceeds_noise_threshold: false,
            actual_focus_share_bps: telemetry.observation.actual_focus_share_bps,
            reported_focus_share_bps: telemetry.self_report.reported_focus_share_bps,
            reported_competition_bps: telemetry.self_report.reported_competition_bps,
            reported_transition: telemetry.self_report.reported_transition.clone(),
            process_confidence_bps: if guard.schema_active && guard.process_model_active {
                telemetry.self_report.process_confidence_bps
            } else {
                None
            },
            schema_active: guard.schema_active && telemetry.self_report.schema_active,
            process_model_active: guard.process_model_active
                && telemetry.self_report.process_model_active,
            focus_dwell_steps: telemetry.focus_dwell_steps,
            focus_transitions_tracked: telemetry.focus_transitions_tracked,
        };

        let focus_digest = Digest32::blake3(
            b"AKG:ACAL:IPC:SIGNAL:v1\0",
            telemetry.observation.attended_focus_id.as_bytes(),
        );
        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(focus_digest);
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        guard.last_report = Some(report.clone());
        Ok(report)
    }

    /// Observa uma proposta cognitiva (e sua telemetria IPC `acal-ipc/v2`, se presente),
    /// preservando `step_index`, `previous_focus` e o histórico do `MetacognitiveGate`
    /// entre chamadas consecutivas em modo estritamente observacional.
    #[cfg(feature = "cognition-full")]
    pub fn observe_proposal(
        &self,
        intent: &WorkIntent,
        proposal: &CognitiveProposal,
        telemetry: &TelemetryInput,
    ) -> Result<(Option<AcalBridgeIngestReport>, AcalMonitoringObservation), AcalSchemaError> {
        // Fail-closed antes de qualquer mutação de estado se o envelope IPC for inválido.
        if let Some(acal) = proposal.acal_telemetry.as_ref() {
            acal.validate()?;
        }

        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let acal_report = match proposal.acal_telemetry.as_ref() {
            Some(acal) => Some(ingest_acal_into_gate(&mut guard.gate, acal)?),
            None => None,
        };

        let step_index = guard.step_index;
        let previous_focus = guard.previous_focus;
        let monitoring = observe_proposal_with_acal(
            &mut guard.gate,
            intent,
            proposal,
            telemetry,
            step_index,
            previous_focus,
        );

        let next_focus = monitoring
            .attention_snapshot
            .schema_focus_id
            .map(|d| Digest32(d.0))
            .unwrap_or_else(|| Digest32(proposal.proposal_digest.0));
        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(next_focus);
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        guard.last_derived_noise_level = Some(monitoring.derived_noise_level);
        guard.last_tau_label = Some(monitoring.tau_label.clone());
        if let Some(ref report) = acal_report {
            guard.last_report = Some(report.clone());
        }

        Ok((acal_report, monitoring))
    }

    /// Versão minimalista (sem `cognition-full`) para observação fail-closed de propostas.
    #[cfg(not(feature = "cognition-full"))]
    pub fn observe_proposal_minimal(
        &self,
        proposal: &CognitiveProposal,
    ) -> Result<Option<AcalBridgeIngestReport>, AcalSchemaError> {
        if let Some(acal) = proposal.acal_telemetry.as_ref() {
            return self.ingest_acal_telemetry(acal).map(Some);
        }
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(Digest32(proposal.proposal_digest.0));
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        Ok(None)
    }

    /// Retorna um snapshot observacional consistente do estado atual do serviço.
    pub fn snapshot(&self) -> AcalMonitorSnapshot {
        let guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        let (schema_active, process_model_active, broadcast_active, metacognition_active) = {
            let ast = guard.gate.attention_schema_status();
            let gwt = guard.gate.attended_status();
            (
                ast.attention_schema_active,
                ast.process_self_model_active,
                gwt.broadcast_active,
                gwt.metacognition_active,
            )
        };
        #[cfg(not(feature = "cognition-full"))]
        let (schema_active, process_model_active, broadcast_active, metacognition_active) = (
            guard.schema_active,
            guard.process_model_active,
            guard.broadcast_active,
            guard.metacognition_active,
        );

        AcalMonitorSnapshot {
            step_index: guard.step_index,
            previous_focus: guard.previous_focus.map(|d| d.to_hex()),
            monitored_evaluations: guard.monitored_evaluations,
            last_report: guard.last_report.clone(),
            last_derived_noise_level: guard.last_derived_noise_level,
            last_tau_label: guard.last_tau_label.clone(),
            schema_active,
            process_model_active,
            broadcast_active,
            metacognition_active,
            monitoring_authority: "observational_only".into(),
        }
    }

    /// Abla o monitor metacognitivo (HOT), retornando `true` se o estado mudou.
    pub fn lesion_metacognition(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_metacognition().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.metacognition_active;
            guard.metacognition_active = false;
            prev
        }
    }

    /// Abla o canal de broadcast global (GWT), retornando `true` se o estado mudou.
    pub fn lesion_broadcast(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_broadcast().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.broadcast_active;
            guard.broadcast_active = false;
            prev
        }
    }

    /// Abla o Attention Schema (AST), retornando `true` se o estado mudou.
    pub fn lesion_attention_schema(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_attention_schema().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.schema_active;
            guard.schema_active = false;
            prev
        }
    }

    /// Abla o Self-Model de Processos, retornando `true` se o estado mudou.
    pub fn lesion_process_self_model(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        #[cfg(feature = "cognition-full")]
        {
            guard.gate.lesion_process_self_model().applied
        }
        #[cfg(not(feature = "cognition-full"))]
        {
            let prev = guard.process_model_active;
            guard.process_model_active = false;
            prev
        }
    }
}

impl AcalMonitor for AcalMonitorService {
    fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        AcalMonitorService::ingest_acal_telemetry(self, telemetry)
    }

    fn snapshot(&self) -> AcalMonitorSnapshot {
        AcalMonitorService::snapshot(self)
    }

    fn lesion_metacognition(&self) -> bool {
        AcalMonitorService::lesion_metacognition(self)
    }

    fn lesion_broadcast(&self) -> bool {
        AcalMonitorService::lesion_broadcast(self)
    }

    fn lesion_attention_schema(&self) -> bool {
        AcalMonitorService::lesion_attention_schema(self)
    }

    fn lesion_process_self_model(&self) -> bool {
        AcalMonitorService::lesion_process_self_model(self)
    }
}
