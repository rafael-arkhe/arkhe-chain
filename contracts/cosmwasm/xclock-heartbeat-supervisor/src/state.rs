use cosmwasm_schema::cw_serde;
use cosmwasm_std::Addr;
use cw_storage_plus::Item;

use crate::error::ContractError;
pub use crate::msg::LivenessEnvelopeConfig;

/// Salto máximo nominal de altura entre ticks consecutivos antes de acionar `HOLD` fail-closed.
pub const DEFAULT_MAX_BLOCK_GAP: u64 = 100;

/// Salto máximo nominal de tempo (em segundos) entre ticks consecutivos antes de acionar `HOLD` fail-closed.
pub const DEFAULT_MAX_TIME_GAP_SECS: u64 = 600;

/// Configuração imutável do supervisor `x/clock` v2.
#[cw_serde]
pub struct Config {
    pub admin: Addr,
    pub max_endblocker_gas: u64,
    pub liveness_envelope: LivenessEnvelopeConfig,
}

/// Guarda `O(1)` de recuperação pós-partição assimétrica OOD e deduplicação de liquidação.
#[cw_serde]
pub struct PartitionRecoveryGuard {
    pub max_block_gap: u64,
    pub max_time_gap_secs: u64,
    pub hold_active: bool,
    pub last_settled_hash: String,
}

impl Default for PartitionRecoveryGuard {
    fn default() -> Self {
        Self {
            max_block_gap: DEFAULT_MAX_BLOCK_GAP,
            max_time_gap_secs: DEFAULT_MAX_TIME_GAP_SECS,
            hold_active: false,
            last_settled_hash: String::new(),
        }
    }
}

/// Decisão determinística da guarda `PartitionRecoveryGuard` ao avaliar um tick `ClockEndBlock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    /// Tick dentro da janela nominal e sem duplicidade de hash: autorizado a liquidar.
    Allow,
    /// Salto OOD assimétrico de altura ou tempo detectado: entrar em `HOLD` sem avançar liquidação.
    EnterHold { block_gap: u64, time_gap_secs: u64 },
}

impl PartitionRecoveryGuard {
    /// Constrói a guarda com limites nominais validados (> 0).
    pub fn new(max_block_gap: u64, max_time_gap_secs: u64) -> Result<Self, ContractError> {
        if max_block_gap == 0 || max_time_gap_secs == 0 {
            return Err(ContractError::InvalidPartitionGuardWindow {
                max_block_gap,
                max_time_gap_secs,
            });
        }
        Ok(Self {
            max_block_gap,
            max_time_gap_secs,
            hold_active: false,
            last_settled_hash: String::new(),
        })
    }

    /// Valida monotonia, janela OOD assimétrica de altura/tempo, estado `HOLD` e deduplicação de hash em `O(1)`.
    pub fn evaluate_tick(
        &self,
        has_previous_tick: bool,
        ref_height: u64,
        ref_time_secs: u64,
        current_height: u64,
        current_time_secs: u64,
        hash: &str,
    ) -> Result<GuardDecision, ContractError> {
        if self.hold_active {
            return Err(ContractError::PartitionHoldActive {
                last_settled_hash: self.last_settled_hash.clone(),
            });
        }

        if has_previous_tick {
            if current_height < ref_height {
                return Err(ContractError::NonMonotonicBlockHeight {
                    provided: current_height,
                    last: ref_height,
                });
            }

            let block_gap = current_height.saturating_sub(ref_height);
            let time_gap_secs = current_time_secs.saturating_sub(ref_time_secs);
            if block_gap > self.max_block_gap || time_gap_secs > self.max_time_gap_secs {
                return Ok(GuardDecision::EnterHold {
                    block_gap,
                    time_gap_secs,
                });
            }
        }

        if !self.last_settled_hash.is_empty() && self.last_settled_hash == hash {
            return Err(ContractError::DuplicateSettledHash {
                hash: hash.to_string(),
            });
        }

        Ok(GuardDecision::Allow)
    }

    /// Ativa `HOLD` fail-closed sem alterar `last_settled_hash`.
    pub fn enter_hold(&mut self) {
        self.hold_active = true;
    }

    /// Libera `HOLD` durante recuperação explícita `SudoMsg::Unjail`, preservando `last_settled_hash`.
    pub fn release_hold(&mut self) {
        self.hold_active = false;
    }

    /// Registra liquidação concluída e atualiza o último hash liquidado.
    pub fn record_settlement(&mut self, hash: String) {
        self.hold_active = false;
        self.last_settled_hash = hash;
    }
}

/// Estado compacto `O(1)` de vivacidade atualizado no `SudoMsg::ClockEndBlock` e `SudoMsg::Unjail`.
#[cw_serde]
#[derive(Default)]
pub struct HeartbeatState {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
    pub unjail_count: u64,
    pub last_unjail_height: u64,
    pub last_unjail_time: u64,
    /// Timestamp (segundos) em que o contrato entrou em estado de jail/violação de TTL até recuperação.
    pub jailed_since: Option<u64>,
    /// Indica que `SudoMsg::Unjail` foi recebido e aguarda um novo `ClockEndBlock` válido.
    pub unjail_recovery_pending: bool,
    /// Última deriva temporal OOD (em segundos) observada nos batimentos.
    pub last_ood_drift_secs: u64,
    #[serde(default)]
    pub partition_guard: PartitionRecoveryGuard,
}

/// Chave curta para reduzir sobrecarga de armazenamento no caminho quente do EndBlocker.
pub const CONFIG: Item<Config> = Item::new("c");

/// Estado único de heartbeat (1 leitura + 1 gravação por tick EndBlocker).
pub const HEARTBEAT_STATE: Item<HeartbeatState> = Item::new("h");
