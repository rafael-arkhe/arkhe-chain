//! Contrato CosmWasm `ReceiptAnchor` (Integração Arkhe–Juno com `x/feepay` e Axelar GMP).
//!
//! Permite ancorar recibos imutáveis de proveniência/execução provenientes de cadeias Arkhe
//! na rede Juno com patrocínio de taxas via módulo `x/feepay`, verificação explícita low-`s`
//! antes de `secp256k1_verify`, limite de taxa por emissor, allowlist de relayers gerenciada
//! por governança, sequência monotônica com raiz MMR determinística e ponte Axelar GMP com
//! declaração explícita de confiança (50 validadores, quadratic voting, quórum 2/3).

pub mod contract;
pub mod error;
pub mod msg;
pub mod state;

pub use crate::error::ContractError;
