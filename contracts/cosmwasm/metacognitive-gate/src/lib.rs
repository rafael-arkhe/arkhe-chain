//! Contrato CosmWasm `MetacognitiveGate` para governança nativa na Juno `uni-7`.
//!
//! Implementa os invariantes MG-1 a MG-7 em aritmética inteira de ponto fixo (`1e6`),
//! consulta diretamente os contratos DAODAO, Agents DAO, `agent-registry` (`codeId 69`)
//! e `task-ledger`/`escrow` na `uni-7`, e emite mensagens cross-chain vinculadas por
//! `chain_id` e `bridge_nonce` para promoção atômica na EVM.

pub mod contract;
pub mod error;
pub mod msg;
pub mod state;

pub use crate::error::ContractError;
