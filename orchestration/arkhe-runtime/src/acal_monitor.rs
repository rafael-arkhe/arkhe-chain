//! Serviço observacional dedicado para o ciclo de vida ACAL (`AcalMonitorService`).
//!
//! Encapsula o estado atencional e metacognitivo (`MetacognitiveGate`, `step_index`,
//! `previous_focus` e último relatório ingerido) sob um `Mutex`, operando em modo
//! estritamente observacional e fail-closed sem qualquer autoridade de execução ou
//! autorização fora de `ContainmentGate`.

use std::collections::HashMap;
use std::sync::Mutex;

#[cfg(feature = "cognition-full")]
use arkhe_cognition_bridge::TelemetryInput;
use arkhe_cognition_bridge::{
    AcalBridgeIngestReport, AcalSchemaError, AcalTauLabel, AcalTelemetryIpc, CognitiveProposal,
    ContextPolicy,
};
#[cfg(feature = "cognition-full")]
use arkhe_core::work::WorkIntent;
use arkhe_core::Digest32;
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
    pub(crate) trusted_signers: HashMap<String, Vec<u8>>,
    pub(crate) last_nonce_by_signer: HashMap<String, u64>,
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
            trusted_signers: HashMap::new(),
            last_nonce_by_signer: HashMap::new(),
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

    /// Registra uma chave pública ML-DSA-65 confiável associada a `signer_key_id`
    /// para autenticação de envelopes `CONFIRMADO`.
    pub fn register_trusted_signer(&self, signer_key_id: impl Into<String>, public_key: Vec<u8>) {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        guard
            .trusted_signers
            .insert(signer_key_id.into(), public_key);
    }

    /// Construtor fluente que registra uma chave pública ML-DSA-65 confiável.
    pub fn with_trusted_signer(
        self,
        signer_key_id: impl Into<String>,
        public_key: Vec<u8>,
    ) -> Self {
        self.register_trusted_signer(signer_key_id, public_key);
        self
    }

    /// Verifica assinatura ML-DSA-65 (`ContextPolicy::Strict`) e monotonicidade de `nonce`
    /// antes de permitir `AcalTauLabel::Confirmado`. Qualquer falha degrada o rótulo
    /// para `AcalTauLabel::Indeterminado` em modo fail-closed sem avançar o nonce.
    fn resolve_verified_telemetry(
        state: &mut AcalMonitorState,
        telemetry: &AcalTelemetryIpc,
    ) -> AcalTelemetryIpc {
        if telemetry.tau_status != AcalTauLabel::Confirmado {
            return telemetry.clone();
        }

        let verified_nonce = (|| -> Option<(String, u64)> {
            let key_id = telemetry
                .signer_key_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let public_key = state.trusted_signers.get(key_id)?;
            let nonce = telemetry.nonce.filter(|&n| n > 0)?;
            let last_nonce = state.last_nonce_by_signer.get(key_id).copied().unwrap_or(0);
            if nonce <= last_nonce {
                return None;
            }
            telemetry
                .verify_mldsa65(public_key, ContextPolicy::Strict)
                .ok()?;
            Some((key_id.to_string(), nonce))
        })();

        match verified_nonce {
            Some((key_id, nonce)) => {
                state.last_nonce_by_signer.insert(key_id, nonce);
                telemetry.clone()
            }
            None => {
                let mut degraded = telemetry.clone();
                degraded.tau_status = AcalTauLabel::Indeterminado;
                degraded
            }
        }
    }

    /// Valida e ingere um envelope `acal-ipc/v2` em modo fail-closed.
    ///
    /// Qualquer violação de versão (`acal-ipc/v1`), proveniência ou limites numéricos
    /// é rejeitada antes de adquirir o `Mutex` ou mutar o estado interno.
    /// Envelopes `CONFIRMADO` sem assinatura ML-DSA-65 válida (`ContextPolicy::Strict`)
    /// ou com `nonce` repetido/não-monotônico são degradados para `INDETERMINADO`.
    pub fn ingest_acal_telemetry(
        &self,
        telemetry: &AcalTelemetryIpc,
    ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
        // Validação estrutural fail-closed antes de qualquer aquisição de lock ou mutação de estado.
        telemetry.validate_structure()?;

        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let effective_telemetry = Self::resolve_verified_telemetry(&mut guard, telemetry);

        #[cfg(feature = "cognition-full")]
        let report = ingest_acal_into_gate(&mut guard.gate, &effective_telemetry)?;
        #[cfg(not(feature = "cognition-full"))]
        let report = AcalBridgeIngestReport {
            provenance: effective_telemetry.provenance.clone(),
            tau_status: effective_telemetry.tau_status,
            modeling_scope: if guard.schema_active && guard.process_model_active {
                effective_telemetry.modeling_scope.clone()
            } else {
                "StaticParametersOnly".into()
            },
            broadcast_attended: guard.broadcast_active
                && effective_telemetry.broadcast_event.broadcast_active,
            effective_noise: effective_telemetry.broadcast_event.effective_noise,
            calibrated_confidence_bps: if guard.metacognition_active {
                effective_telemetry
                    .broadcast_event
                    .calibrated_confidence_bps
            } else {
                None
            },
            exceeds_noise_threshold: false,
            actual_focus_share_bps: effective_telemetry.observation.actual_focus_share_bps,
            reported_focus_share_bps: effective_telemetry.self_report.reported_focus_share_bps,
            reported_competition_bps: effective_telemetry.self_report.reported_competition_bps,
            reported_transition: effective_telemetry.self_report.reported_transition.clone(),
            process_confidence_bps: if guard.schema_active && guard.process_model_active {
                effective_telemetry.self_report.process_confidence_bps
            } else {
                None
            },
            schema_active: guard.schema_active && effective_telemetry.self_report.schema_active,
            process_model_active: guard.process_model_active
                && effective_telemetry.self_report.process_model_active,
            focus_dwell_steps: effective_telemetry.focus_dwell_steps,
            focus_transitions_tracked: effective_telemetry.focus_transitions_tracked,
        };

        let focus_digest = Digest32::blake3(
            b"AKG:ACAL:IPC:SIGNAL:v1\0",
            effective_telemetry.observation.attended_focus_id.as_bytes(),
        );
        guard.step_index = guard.step_index.saturating_add(1);
        guard.previous_focus = Some(focus_digest);
        guard.monitored_evaluations = guard.monitored_evaluations.saturating_add(1);
        guard.last_tau_label = Some(report.tau_status.as_str().to_string());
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
            acal.validate_structure()?;
        }

        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let acal_report = match proposal.acal_telemetry.as_ref() {
            Some(acal) => {
                let effective = Self::resolve_verified_telemetry(&mut guard, acal);
                Some(ingest_acal_into_gate(&mut guard.gate, &effective)?)
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_bridge::{
        AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalProcessObservationIpc, AcalProvenance,
        AcalSelfReportIpc, ACAL_IPC_SCHEMA_VERSION,
    };

    fn sample_hw_confirmado() -> AcalTelemetryIpc {
        AcalTelemetryIpc {
            schema_version: ACAL_IPC_SCHEMA_VERSION.into(),
            provenance: AcalProvenance::HardwareAttested {
                attestation_digest: "sha256:9f86d081884c7d659a2feaa0c55ad015".into(),
            },
            tau_status: AcalTauLabel::Confirmado,
            modeling_scope: "ProcessDynamics".into(),
            observation: AcalProcessObservationIpc {
                step_index: 0,
                competing_signals: vec![AcalCompetingSignalIpc {
                    signal_id: "sig-anchor".into(),
                    label: "anchor".into(),
                    salience_bps: 7_500,
                    noise_level: 0.08,
                }],
                attended_focus_id: "sig-anchor".into(),
                actual_focus_share_bps: 10_000,
                actual_competition_bps: 0,
                actual_transition: "Acquire".into(),
                first_order_task_succeeded: true,
            },
            self_report: AcalSelfReportIpc {
                modeling_scope: "ProcessDynamics".into(),
                reported_focus_id: Some("sig-anchor".into()),
                reported_focus_share_bps: 10_000,
                reported_competition_bps: 0,
                reported_transition: "Acquire".into(),
                process_confidence_bps: Some(8_500),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            },
            broadcast_event: AcalBroadcastEventIpc {
                broadcast_id: "sig-anchor".into(),
                source_module: "arkhe-runtime-python".into(),
                salience_bps: 7_500,
                noise_level: 0.08,
                effective_noise: 0.04,
                calibrated_confidence_bps: Some(7_000),
                broadcast_active: true,
                metacognition_active: true,
            },
            focus_dwell_steps: 1,
            focus_transitions_tracked: 0,
            signature_mldsa65: None,
            signer_key_id: None,
            nonce: None,
            fips204_context: None,
        }
    }

    #[test]
    fn unsigned_or_replayed_acal_ipc_never_promotes_to_confirmado() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x5Au8; 32]);
        let service =
            AcalMonitorService::new().with_trusted_signer("tee-signer-1", pk.to_bytes().to_vec());

        // 1. Envelope HardwareAttested sem assinatura ML-DSA-65 degrada para INDETERMINADO.
        let unsigned = sample_hw_confirmado();
        let report_unsigned = service
            .ingest_acal_telemetry(&unsigned)
            .expect("ingestão fail-closed deve degradar sem pânico");
        assert_eq!(report_unsigned.tau_status, AcalTauLabel::Indeterminado);
        assert_eq!(
            service.snapshot().last_tau_label.as_deref(),
            Some("INDETERMINADO")
        );

        // 2. Envelope assinado com contexto FIPS 204 vazio ou incorreto degrada para INDETERMINADO.
        let mut wrong_ctx = sample_hw_confirmado();
        wrong_ctx
            .sign_mldsa65("tee-signer-1", 1, &sk)
            .expect("assinatura válida");
        wrong_ctx.fips204_context = Some(String::new());
        let report_bad_ctx = service
            .ingest_acal_telemetry(&wrong_ctx)
            .expect("contexto vazio deve degradar");
        assert_eq!(report_bad_ctx.tau_status, AcalTauLabel::Indeterminado);

        // 3. Envelope assinado por signer não registrado degrada para INDETERMINADO.
        let (_, other_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0xA5u8; 32]);
        let mut untrusted = sample_hw_confirmado();
        untrusted
            .sign_mldsa65("unknown-signer", 1, &other_sk)
            .expect("assinatura");
        let report_untrusted = service
            .ingest_acal_telemetry(&untrusted)
            .expect("signer desconhecido deve degradar");
        assert_eq!(report_untrusted.tau_status, AcalTauLabel::Indeterminado);

        // 4. Envelope legitimamente assinado com ML-DSA-65 + contexto FIPS 204 + nonce=1 promove para CONFIRMADO.
        let mut signed_n1 = sample_hw_confirmado();
        signed_n1
            .sign_mldsa65("tee-signer-1", 1, &sk)
            .expect("assinatura ML-DSA-65 válida");
        let report_n1 = service
            .ingest_acal_telemetry(&signed_n1)
            .expect("envelope assinado com nonce inédito deve ser aceito");
        assert_eq!(report_n1.tau_status, AcalTauLabel::Confirmado);
        assert_eq!(
            service.snapshot().last_tau_label.as_deref(),
            Some("CONFIRMADO")
        );

        // 5. Replay exato do mesmo envelope (nonce=1) NUNCA promove para CONFIRMADO.
        let report_replay = service
            .ingest_acal_telemetry(&signed_n1)
            .expect("replay deve degradar para INDETERMINADO");
        assert_eq!(report_replay.tau_status, AcalTauLabel::Indeterminado);

        // 6. Payload adulterado com nonce=2 degrada e NÃO consome o nonce=2.
        let mut tampered_n2 = sample_hw_confirmado();
        tampered_n2
            .sign_mldsa65("tee-signer-1", 2, &sk)
            .expect("assinatura");
        tampered_n2.focus_dwell_steps = 999;
        let report_tampered = service
            .ingest_acal_telemetry(&tampered_n2)
            .expect("payload adulterado deve degradar");
        assert_eq!(report_tampered.tau_status, AcalTauLabel::Indeterminado);

        // 7. Envelope legítimo com nonce=2 ainda é aceito como CONFIRMADO.
        let mut signed_n2 = sample_hw_confirmado();
        signed_n2
            .sign_mldsa65("tee-signer-1", 2, &sk)
            .expect("assinatura ML-DSA-65 válida para nonce=2");
        let report_n2 = service
            .ingest_acal_telemetry(&signed_n2)
            .expect("nonce=2 legítimo deve promover para CONFIRMADO");
        assert_eq!(report_n2.tau_status, AcalTauLabel::Confirmado);
    }
}
