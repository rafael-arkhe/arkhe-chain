//! Contrato CosmWasm `ReceiptAnchor` (Protótipo 2 — Integração 5 `x/feepay` Arkhe–Juno).
//!
//! Permite ancorar recibos imutáveis de provenance/execução provenientes de cadeias Arkhe
//! na rede Juno com patrocínio de taxas via módulo `x/feepay`, restringindo a escrita
//! estritamente aos relayers cadastrados em `fee_pay_allowed_senders`.

pub mod contract;
pub mod error;
pub mod msg;
pub mod state;

pub use crate::error::ContractError;
