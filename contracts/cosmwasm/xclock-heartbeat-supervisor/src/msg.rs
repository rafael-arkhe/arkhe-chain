use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Addr;

pub use crate::state::PartitionRecoveryGuard;

/// Configuração do envelope operacional de vivacidade do supervisor `x/clock` v2.
#[cw_serde]
pub struct LivenessEnvelopeConfig {
    /// Janela máxima (em segundos) entre o último batimento registrado e o instante avaliado.
    pub max_heartbeat_ttl_secs: u64,
    /// Deriva temporal OOD máxima permitida (em segundos) antes de falhar fechado.
    pub max_ood_drift_secs: u64,
}

/// Veredito determinístico de vivacidade retornado para consumidores (`ActionGate` / relayer).
#[cw_serde]
pub enum ClockLivenessStatus {
    /// Relógio `x/clock` v2 dentro da janela válida de TTL, sem jail pendente e sem deriva OOD.
    Healthy,
    /// Falha fechada: consumidor deve rejeitar com `REJECTED_INDETERMINATE`.
    RejectedIndeterminate { reason: String },
}

/// Mensagem de instanciação do supervisor `x/clock` v2.
#[cw_serde]
#[derive(Default)]
pub struct InstantiateMsg {
    /// Endereço administrativo opcional (padrão: `info.sender`).
    pub admin: Option<String>,
    /// Teto configurado de gás por contrato no EndBlocker (padrão: 100_000, máximo Juno x/clock v2).
    pub max_endblocker_gas: Option<u64>,
    /// Configuração opcional do envelope operacional de vivacidade (TTL máximo e deriva OOD).
    #[serde(default)]
    pub liveness_envelope: Option<LivenessEnvelopeConfig>,
    /// Salto máximo nominal de altura antes de ativar `HOLD` (padrão: 100 blocos).
    #[serde(default)]
    pub max_block_gap: Option<u64>,
    /// Salto máximo nominal de tempo em segundos antes de ativar `HOLD` (padrão: 600s).
    #[serde(default)]
    pub max_time_gap_secs: Option<u64>,
}

/// Mensagens Sudo invocadas pelo módulo Juno `x/clock` v2.
#[cw_serde]
pub enum SudoMsg {
    /// EndBlocker `x/clock` v2: gravação única `O(1)` de estado de heartbeat.
    ClockEndBlock { hash: String },
    /// Recuperação obrigatória `Sudo(unjail)` exigida antes de `junod tx clock register-contract`.
    Unjail {},
}

/// Mensagens de consulta somente leitura do supervisor `x/clock` v2.
#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Avalia deterministicamente o envelope operacional de vivacidade no instante `now_secs`.
    #[returns(LivenessEnvelopeResponse)]
    EvaluateLivenessEnvelope { now_secs: u64 },
    /// Retorna metadados comprovando suporte a `Sudo(unjail)` para verificação pré-registro.
    #[returns(JailRecoveryCapabilityResponse)]
    JailRecoveryCapability {},
}

/// Resposta determinística da consulta `EvaluateLivenessEnvelope`.
#[cw_serde]
pub struct LivenessEnvelopeResponse {
    pub status: ClockLivenessStatus,
    /// Código canônico de decisão para consumidores (`HEALTHY` ou `REJECTED_INDETERMINATE`).
    pub decision_code: String,
    pub evaluated_at_secs: u64,
    pub envelope: LivenessEnvelopeConfig,
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
    pub unjail_count: u64,
    pub last_unjail_height: u64,
    pub last_unjail_time: u64,
    pub jailed_since: Option<u64>,
    pub unjail_recovery_pending: bool,
    pub last_ood_drift_secs: u64,
    #[serde(default)]
    pub partition_guard: PartitionRecoveryGuard,
}

/// Resposta da consulta `JailRecoveryCapability`.
#[cw_serde]
pub struct JailRecoveryCapabilityResponse {
    pub sudo_unjail_supported: bool,
    pub contract_name: String,
    pub contract_version: String,
    pub admin: Addr,
    pub max_endblocker_gas: u64,
    pub unjail_count: u64,
    pub last_unjail_height: u64,
    pub last_unjail_time: u64,
}
