use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Addr;

/// Mensagem de instanciação do supervisor `x/clock` v2.
#[cw_serde]
pub struct InstantiateMsg {
    /// Endereço administrativo opcional (padrão: `info.sender`).
    pub admin: Option<String>,
    /// Teto configurado de gás por contrato no EndBlocker (padrão: 100_000, máximo Juno x/clock v2).
    pub max_endblocker_gas: Option<u64>,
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
    /// Retorna o estado atual do heartbeat monotônico.
    #[returns(HeartbeatStateResponse)]
    HeartbeatState {},
    /// Retorna metadados comprovando suporte a `Sudo(unjail)` para verificação pré-registro.
    #[returns(JailRecoveryCapabilityResponse)]
    JailRecoveryCapability {},
}

/// Resposta da consulta `HeartbeatState`.
#[cw_serde]
pub struct HeartbeatStateResponse {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
    pub unjail_count: u64,
    pub last_unjail_height: u64,
    pub last_unjail_time: u64,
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
