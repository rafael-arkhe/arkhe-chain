//! Contrato CosmWasm `xclock-heartbeat-supervisor` (Juno `x/clock` v2 — ADR-020).
//!
//! Executa no EndBlocker do módulo `x/clock` v2 da Juno via `SudoMsg::ClockEndBlock { hash }`
//! com escrita única `O(1)` em armazenamento, sem loops, sem coleções dinâmicas e sem
//! submensagens, mantendo o consumo de gás muito abaixo do teto de 100.000 gas/contrato.
//!
//! Implementa `SudoMsg::Unjail {}` e consultas somente leitura de capacidades para que a
//! verificação pré-registro confirme recuperação antes de `junod tx clock register-contract`.

pub mod contract;
pub mod error;
pub mod msg;
pub mod state;

pub use crate::error::ContractError;
