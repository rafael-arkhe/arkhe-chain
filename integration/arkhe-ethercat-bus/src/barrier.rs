//! Integração obrigatória com `arkhe-barrier` para concessão mediada antes de
//! energizar servo-drives e preempção imediata com transição para estado seguro
//! e registro `PreemptedUncertain` para reconciliação.

use crate::actuators::DOF_COUNT;
use crate::cia402::{control_bits, Cia402State};
use arkhe_barrier::preempt::{
    preempt_target, Preemption, PreemptionDriver, PreemptionPhase, PreemptionTarget,
    TerminationResult,
};
use arkhe_barrier::{
    admit_mediated, BarrierQualification, Channel, ChannelPolicyBinding, HoldReason, MediatedGrant,
    Release,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;

/// Modo de parada segura comandado aos 33 drives em caso de preempção ou violação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafeStopMode {
    /// Parada rápida controlada CiA 402 (`Controlword = 0x0002`).
    QuickStop,
    /// Corte imediato de torque/potência STO (`Controlword = 0x0000`).
    SafeTorqueOff,
}

impl SafeStopMode {
    /// Palavra de controle CiA 402 correspondente ao modo de parada segura.
    pub const fn controlword(self) -> u16 {
        match self {
            Self::QuickStop => control_bits::CMD_QUICK_STOP,
            Self::SafeTorqueOff => control_bits::CMD_DISABLE_VOLTAGE_STO,
        }
    }

    /// Estado CiA 402 esperado após aplicação do comando de parada segura.
    pub const fn expected_state(self) -> Cia402State {
        match self {
            Self::QuickStop => Cia402State::QuickStopActive,
            Self::SafeTorqueOff => Cia402State::SwitchOnDisabled,
        }
    }
}

/// Registro de reconciliação gerado quando efeitos motores em voo são preemptados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationRecord {
    pub cycle_seq: u64,
    pub target_id: String,
    pub stop_mode: SafeStopMode,
    pub reason: String,
    pub requires_reconciliation: bool,
    pub affected_drives: usize,
    pub evidence_digest: [u8; 32],
}

/// Erro de supervisão da barreira ao tentar energizar ou comandar o barramento.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum BarrierError {
    #[error("energização bloqueada pela arkhe-barrier: {reason:?}")]
    Held { reason: HoldReason },
    #[error("barramento em estado preemptado; reconciliação obrigatória antes de reenergizar")]
    PreemptedPendingReconciliation,
}

/// Driver de preempção EtherCAT conectado à `arkhe-barrier`.
///
/// Ao ser invocado por [`preempt_target`], sinaliza de forma atômica (sem bloqueio
/// nem alocação) o acionamento imediato de Quick Stop / STO nos 33 drives.
#[derive(Debug, Clone)]
pub struct EtherCatPreemptionDriver {
    stop_latched: Arc<AtomicBool>,
    sto_mode: bool,
}

impl EtherCatPreemptionDriver {
    /// Cria um novo driver de preempção acoplado ao latch atômico do mestre.
    pub fn new(stop_latched: Arc<AtomicBool>, mode: SafeStopMode) -> Self {
        Self {
            stop_latched,
            sto_mode: matches!(mode, SafeStopMode::SafeTorqueOff),
        }
    }

    /// Indica se o latch de parada segura foi disparado pela barreira.
    pub fn is_latched(&self) -> bool {
        self.stop_latched.load(Ordering::SeqCst)
    }

    /// Modo de parada configurado para este driver.
    pub fn mode(&self) -> SafeStopMode {
        if self.sto_mode {
            SafeStopMode::SafeTorqueOff
        } else {
            SafeStopMode::QuickStop
        }
    }
}

impl PreemptionDriver for EtherCatPreemptionDriver {
    fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
        self.stop_latched.store(true, Ordering::SeqCst);
        TerminationResult::Terminated
    }
}

/// Supervisor de barreira que governa a energização e a preempção dos 33 atuadores.
#[derive(Debug)]
pub struct BarrierSupervisor {
    active_grant: Option<MediatedGrant>,
    stop_latched: Arc<AtomicBool>,
    last_preemption: Option<Preemption>,
    reconciliation_log: Vec<ReconciliationRecord>,
}

impl Default for BarrierSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl BarrierSupervisor {
    /// Cria um supervisor fail-closed (sem concessão ativa até mediação explícita).
    pub fn new() -> Self {
        Self {
            active_grant: None,
            stop_latched: Arc::new(AtomicBool::new(false)),
            last_preemption: None,
            reconciliation_log: Vec::new(),
        }
    }

    /// Referência compartilhada ao latch atômico de parada segura para leitura no laço RT.
    pub fn stop_latch(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_latched)
    }

    /// Retorna `true` somente quando há concessão mediada válida e nenhuma preempção pendente.
    pub fn is_energize_permitted(&self) -> bool {
        self.active_grant.is_some() && !self.stop_latched.load(Ordering::Acquire)
    }

    /// Retorna a concessão mediada ativa, se houver.
    pub fn active_grant(&self) -> Option<&MediatedGrant> {
        self.active_grant.as_ref()
    }

    /// Retorna o último resultado de preempção da barreira.
    pub fn last_preemption(&self) -> Option<&Preemption> {
        self.last_preemption.as_ref()
    }

    /// Histórico de registros de reconciliação gerados após preempções.
    pub fn reconciliation_log(&self) -> &[ReconciliationRecord] {
        &self.reconciliation_log
    }

    /// Solicita concessão mediada junto à `arkhe-barrier` para energizar os 33 drives.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_energize(
        &mut self,
        effect_id: &[u8],
        channel: Channel,
        binding: Option<&ChannelPolicyBinding>,
        qualification: Option<&BarrierQualification>,
        qualification_key: &[u8; 32],
        observed_engine: [u8; 32],
        observed_binary: [u8; 32],
        now: i64,
    ) -> Result<&MediatedGrant, BarrierError> {
        if self.stop_latched.load(Ordering::SeqCst) {
            return Err(BarrierError::PreemptedPendingReconciliation);
        }

        match admit_mediated(
            effect_id,
            channel,
            binding,
            qualification,
            qualification_key,
            observed_engine,
            observed_binary,
            now,
        ) {
            Release::Mediated(grant) => {
                self.active_grant = Some(*grant);
                Ok(self
                    .active_grant
                    .as_ref()
                    .expect("concessão recém-armazenada"))
            }
            Release::Held(reason) => {
                self.active_grant = None;
                Err(BarrierError::Held { reason })
            }
        }
    }

    /// Preempta efeitos motores em voo via `arkhe-barrier`, comanda parada segura
    /// (Quick Stop ou STO) e registra `PreemptedUncertain` para reconciliação.
    pub fn preempt_in_flight(
        &mut self,
        cycle_seq: u64,
        target_id: impl Into<String>,
        mode: SafeStopMode,
        cause: &str,
    ) -> Preemption {
        let target_id_str = target_id.into();
        let target = PreemptionTarget::Custom(target_id_str.clone());
        let driver = EtherCatPreemptionDriver::new(Arc::clone(&self.stop_latched), mode);
        let outcome = preempt_target(&target, PreemptionPhase::PostDispatch, &driver);

        // Revoga imediatamente a concessão ativa ao entrar em preempção.
        self.active_grant = None;
        self.last_preemption = Some(outcome.clone());

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:ETHERCAT:PREEMPT:v1\0");
        hasher.update(&cycle_seq.to_le_bytes());
        hasher.update(target_id_str.as_bytes());
        hasher.update(cause.as_bytes());
        let evidence_digest = *hasher.finalize().as_bytes();

        self.reconciliation_log.push(ReconciliationRecord {
            cycle_seq,
            target_id: target_id_str,
            stop_mode: mode,
            reason: format!("{cause} | {outcome:?}"),
            requires_reconciliation: outcome.requires_reconciliation(),
            affected_drives: DOF_COUNT,
            evidence_digest,
        });

        outcome
    }

    /// Conclui a reconciliação explícita de operador após inspeção dos 33 drives,
    /// liberando o latch para que uma nova concessão mediada possa ser solicitada.
    pub fn acknowledge_reconciliation(&mut self) {
        self.stop_latched.store(false, Ordering::SeqCst);
        self.active_grant = None;
    }
}

#[cfg(test)]
mod seam_tests {
    use super::*;

    #[test]
    fn barrier_supervisor_preemption_enforces_safe_stop_controlword_and_reconciliation() {
        let mut supervisor = BarrierSupervisor::new();
        assert!(!supervisor.is_energize_permitted());

        assert_eq!(SafeStopMode::QuickStop.controlword(), 0x0002);
        assert_eq!(SafeStopMode::SafeTorqueOff.controlword(), 0x0000);

        let preemption = supervisor.preempt_in_flight(
            42,
            "seam-dual-channel-fault",
            SafeStopMode::SafeTorqueOff,
            "falha de verificação de torque em canal duplo",
        );
        assert!(preemption.requires_reconciliation());
        assert!(!supervisor.is_energize_permitted());
        assert_eq!(supervisor.reconciliation_log().len(), 1);
        assert_eq!(
            supervisor.reconciliation_log()[0].stop_mode,
            SafeStopMode::SafeTorqueOff
        );
        assert_eq!(supervisor.reconciliation_log()[0].affected_drives, DOF_COUNT);
    }
}
