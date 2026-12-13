use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::Addr;

/// Mensagem de instanciação do contrato `xclock-heartbeat-supervisor`.
#[cw_serde]
pub struct InstantiateMsg {
    /// Endereço administrativo validado na instanciação.
    pub admin: String,
    /// Orçamento máximo esperado de gás por tick (padrão: 100_000; exige 1..=100_000).
    pub max_gas_budget: Option<u64>,
}

/// Mensagens `sudo` invocadas exclusivamente pelo módulo nativo Juno `x/clock` v2.
#[cw_serde]
pub enum SudoMsg {
    /// Tick EndBlocker enviado a cada bloco pelo `x/clock` v2.
    ClockEndBlock { hash: String },
    /// Recuperação de contrato preso (jailed) via `junod tx clock unjail`.
    Unjail {},
}

/// Consultas somente leitura do supervisor de heartbeat e suas capacidades.
#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Retorna o estado atual do heartbeat monotônico.
    #[returns(HeartbeatResponse)]
    GetHeartbeat {},

    /// Retorna capacidades declaradas (incluindo suporte a `SudoMsg::ClockEndBlock` e `SudoMsg::Unjail`)
    /// e contadores de recuperação para validação pré-registro.
    #[returns(CapabilitiesResponse)]
    GetCapabilities {},

    /// Retorna a configuração administrativa e o teto de gás configurado.
    #[returns(ConfigResponse)]
    GetConfig {},
}

/// Resposta da consulta `GetHeartbeat`.
#[cw_serde]
pub struct HeartbeatResponse {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
}

/// Resposta da consulta `GetCapabilities`.
#[cw_serde]
pub struct CapabilitiesResponse {
    pub contract_name: String,
    pub contract_version: String,
    pub supports_clock_end_block: bool,
    pub supports_unjail: bool,
    pub max_gas_budget: u64,
    pub unjail_count: u64,
    pub last_unjail_height: u64,
    pub last_unjail_time: u64,
}

/// Resposta da consulta `GetConfig`.
#[cw_serde]
pub struct ConfigResponse {
    pub admin: Addr,
    pub max_gas_budget: u64,
}
