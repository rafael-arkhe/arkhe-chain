use cosmwasm_schema::{cw_serde, QueryResponses};
use cosmwasm_std::{Addr, Binary};

use crate::state::{
    AnchoredReceipt, AxelarGmpConfig, AxelarTrustDeclaration, FunctionalEvidenceRef,
    PreregCommitment, RateLimitConfig,
};

/// Entrada de configuração da ponte Axelar GMP na instanciação ou governança.
#[cw_serde]
pub struct AxelarGmpConfigMsg {
    /// Endereço receptor IBC do Axelar GMP na Juno.
    pub ibc_receiver: String,
    /// Allowlist de cadeias de origem permitidas.
    pub allowed_source_chains: Vec<String>,
    /// Allowlist de endereços de contratos `ActionGate` de origem.
    pub allowed_source_addresses: Vec<String>,
    /// Declaração explícita de confiança Axelar (50 validadores, quadratic_voting, quórum 2/3).
    pub trust_declaration: AxelarTrustDeclaration,
}

/// Payload JSON transportado via Axelar GMP para ancoragem de recibos assinados.
#[cw_serde]
pub struct AxelarReceiptPayload {
    pub receipt_hash: String,
    pub timestamp: u64,
    /// Emissor `ActionGate` em hex (chave pública secp256k1 de 33 ou 65 bytes, `0x` opcional).
    pub emitter_address: String,
    /// Assinatura compacta `ECDSA_SECP256K1` de 64 bytes (`r || s`, low-`s`) em base64.
    pub signature: Binary,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub chat_seed: Option<String>,
    #[serde(default)]
    pub functional_evidence: Option<FunctionalEvidenceRef>,
}

/// Mensagem de instanciação do contrato `ReceiptAnchor`.
#[cw_serde]
pub struct InstantiateMsg {
    /// Endereço administrativo do contrato (governança).
    pub admin: String,
    /// Allowlist de endereços de relayers autorizados para execução via `x/feepay`.
    pub allowed_relayers: Vec<String>,
    /// Allowlist de emissores `ActionGate` autorizados (chave pública secp256k1 comprimida de
    /// 33 bytes ou não comprimida de 65 bytes em hex, com prefixo `0x` opcional).
    pub emitter_addresses: Vec<String>,
    /// Configuração opcional de limite de taxa por emissor (padrão: 100 recibos por época de 3600s).
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// Configuração opcional da ponte Axelar GMP com declaração de confiança.
    #[serde(default)]
    pub axelar_gmp: Option<AxelarGmpConfigMsg>,
}

/// Mensagens de execução do contrato `ReceiptAnchor`.
#[cw_serde]
pub enum ExecuteMsg {
    /// Ancora um novo recibo imutável indexado por `receipt_hash`, exigindo relayer autorizado,
    /// emissor conhecido, cota disponível e assinatura secp256k1 low-`s` válida sobre
    /// `SHA-256("{source_chain}:{receipt_hash}:{timestamp}")`.
    AnchorReceipt {
        source_chain: String,
        receipt_hash: String,
        timestamp: u64,
        /// Emissor `ActionGate` em hex (chave pública secp256k1 de 33 ou 65 bytes, `0x` opcional).
        emitter_address: String,
        /// Assinatura compacta `ECDSA_SECP256K1` de 64 bytes (`r || s`) com normalização low-`s` (base64 no JSON).
        signature: Binary,
        #[serde(default)]
        model_id: Option<String>,
        #[serde(default)]
        chat_seed: Option<String>,
        #[serde(default)]
        functional_evidence: Option<FunctionalEvidenceRef>,
    },

    /// Processa um payload Axelar GMP entregue pelo receptor IBC autorizado na Juno,
    /// validando cadeia de origem, contrato de origem, declaração de confiança (50 validadores,
    /// quadratic voting, quórum 2/3), allowlist de emissores, rate limit e assinatura low-`s`.
    ExecuteAxelarGmp {
        source_chain: String,
        source_address: String,
        payload: Binary,
    },

    /// Registra um compromisso imutável pré-registrado de protocolo ACAL (`CommitPrereg`)
    /// antes da ancoragem de qualquer recibo de avaliação/benchmark associado ao `prereg_id`.
    CommitPrereg {
        prereg_id: String,
        protocol_hash: String,
        seed_count: u32,
    },

    /// Atualiza a allowlist de relayers autorizados (restrito ao `admin`).
    UpdateAllowedRelayers { allowed_relayers: Vec<String> },

    /// Atualiza a allowlist de emissores `ActionGate` autorizados (restrito ao `admin`).
    UpdateEmitterAddresses { emitter_addresses: Vec<String> },

    /// Atualiza a configuração de limite de taxa por emissor (restrito ao `admin`).
    UpdateRateLimit { rate_limit: RateLimitConfig },

    /// Atualiza a configuração da ponte Axelar GMP e sua declaração de confiança (restrito ao `admin`).
    UpdateAxelarConfig { axelar_gmp: AxelarGmpConfigMsg },
}

/// Mensagens de consulta do contrato `ReceiptAnchor`.
#[cw_serde]
#[derive(QueryResponses)]
pub enum QueryMsg {
    /// Retorna o recibo ancorado para o `receipt_hash` informado, ou `None` se inexistente.
    #[returns(ReceiptResponse)]
    GetReceipt { receipt_hash: String },

    /// Retorna o recibo ancorado para o número de sequência monotônico informado.
    #[returns(ReceiptResponse)]
    GetReceiptBySequence { sequence: u64 },

    /// Retorna o estado atual da sequência monotônica, `latest_receipt_hash` e `mmr_root`.
    #[returns(AnchorStateResponse)]
    GetAnchorState {},

    /// Retorna a configuração atual de governança, allowlists, rate limit e Axelar GMP.
    #[returns(ConfigResponse)]
    GetConfig {},

    /// Retorna o consumo atual da cota de rate limit de um emissor na época consultada.
    #[returns(IssuerRateLimitResponse)]
    GetIssuerRateLimit {
        emitter_address: String,
        #[serde(default)]
        epoch: Option<u64>,
    },

    /// Retorna a declaração de confiança Axelar GMP configurada no contrato.
    #[returns(TrustDeclarationResponse)]
    GetTrustDeclaration {},

    /// Retorna o compromisso imutável pré-registrado para o `prereg_id` informado, ou `None`.
    #[returns(PreregCommitmentResponse)]
    PreregCommitment { prereg_id: String },
}

/// Resposta da consulta `GetReceipt` e `GetReceiptBySequence`.
#[cw_serde]
pub struct ReceiptResponse {
    pub receipt: Option<AnchoredReceipt>,
}

/// Resposta da consulta `GetAnchorState`.
#[cw_serde]
pub struct AnchorStateResponse {
    pub sequence: u64,
    pub latest_receipt_hash: String,
    pub mmr_root: String,
    pub max_peak_height: u8,
}

/// Resposta da consulta `GetConfig`.
#[cw_serde]
pub struct ConfigResponse {
    pub admin: Addr,
    pub allowed_relayers: Vec<Addr>,
    pub emitter_addresses: Vec<String>,
    pub rate_limit: RateLimitConfig,
    pub axelar_gmp: Option<AxelarGmpConfig>,
}

/// Resposta da consulta `GetIssuerRateLimit`.
#[cw_serde]
pub struct IssuerRateLimitResponse {
    pub emitter_address: String,
    pub epoch: u64,
    pub used: u64,
    pub limit: u64,
    pub remaining: u64,
}

/// Resposta da consulta `GetTrustDeclaration`.
#[cw_serde]
pub struct TrustDeclarationResponse {
    pub trust_declaration: Option<AxelarTrustDeclaration>,
}

/// Resposta da consulta `PreregCommitment`.
#[cw_serde]
pub struct PreregCommitmentResponse {
    pub commitment: Option<PreregCommitment>,
}
