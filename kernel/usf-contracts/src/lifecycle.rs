//! Máquinas de estado normativas da USF (`UCC §7`, `ADR-XCF-002` e `ADR-XCF-005`).

use crate::error::UsfContractError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Estados do ciclo de vida do componente (`UCC §7.1` e `§7.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ComponentLifecycleState {
    Draft,
    Validated,
    Authorized,
    Built,
    Tested,
    Verified,
    Rejected,
    Blocked,
    Failed,
    Expired,
    Revoked,
    Superseded,
}

impl ComponentLifecycleState {
    /// Retorna a representação canônica em caixa alta.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "DRAFT",
            Self::Validated => "VALIDATED",
            Self::Authorized => "AUTHORIZED",
            Self::Built => "BUILT",
            Self::Tested => "TESTED",
            Self::Verified => "VERIFIED",
            Self::Rejected => "REJECTED",
            Self::Blocked => "BLOCKED",
            Self::Failed => "FAILED",
            Self::Expired => "EXPIRED",
            Self::Revoked => "REVOKED",
            Self::Superseded => "SUPERSEDED",
        }
    }

    /// Verifica se a transição `self -> next` é permitida pela tabela normativa `UCC §7.2`.
    ///
    /// Uma versão `REVOKED` nunca pode ser reativada retroativamente.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Validated | Self::Rejected)
                | (
                    Self::Validated,
                    Self::Authorized | Self::Blocked | Self::Rejected
                )
                | (
                    Self::Authorized,
                    Self::Built | Self::Expired | Self::Revoked
                )
                | (Self::Built, Self::Tested | Self::Failed)
                | (Self::Tested, Self::Verified | Self::Failed | Self::Blocked)
                | (Self::Verified, Self::Revoked | Self::Superseded)
        )
    }

    /// Executa a transição de estado em modo fail-closed.
    pub fn transition_to(self, next: Self) -> Result<Self, UsfContractError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(UsfContractError::InvalidLifecycleTransition {
                from: self.as_str().to_string(),
                to: next.as_str().to_string(),
            })
        }
    }
}

impl fmt::Display for ComponentLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Estado operacional do ciclo de vida da execução (`ADR-XCF-002`).
///
/// Por decisão normativa (`ADR-XCF-002`), `UNKNOWN` foi removido desta enumeração e
/// separado em [`ExecutionObservationState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionLifecycleState {
    Created,
    Authenticated,
    Authorized,
    Starting,
    Running,
    CancelRequested,
    Cancelled,
    Completed,
    Failed,
    TimedOut,
    Quarantined,
}

/// Estado de observação da execução (`ADR-XCF-002`), ortogonal a [`ExecutionLifecycleState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionObservationState {
    Known,
    Unknown,
    Reconciling,
    Reconciled,
    Unresolved,
}

impl ExecutionObservationState {
    /// Retorna a representação canônica em caixa alta.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Known => "KNOWN",
            Self::Unknown => "UNKNOWN",
            Self::Reconciling => "RECONCILING",
            Self::Reconciled => "RECONCILED",
            Self::Unresolved => "UNRESOLVED",
        }
    }

    /// Verifica se a transição de observação é permitida por `ADR-XCF-002`.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Known, Self::Unknown)
                | (Self::Unknown, Self::Reconciling)
                | (Self::Reconciling, Self::Reconciled | Self::Unresolved)
                | (Self::Unresolved, Self::Reconciling)
        )
    }

    /// Executa a transição de estado de observação em modo fail-closed.
    pub fn transition_to(self, next: Self) -> Result<Self, UsfContractError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(UsfContractError::InvalidObservationTransition {
                from: self.as_str().to_string(),
                to: next.as_str().to_string(),
            })
        }
    }

    /// Indica se este estado de observação permite a emissão de evidência positiva (`PASS`) de conclusão.
    ///
    /// Por `ADR-XCF-002`: `UNKNOWN`, `RECONCILING` e `UNRESOLVED` proíbem evidência positiva de conclusão.
    #[must_use]
    pub const fn allows_positive_completion_evidence(self) -> bool {
        matches!(self, Self::Known | Self::Reconciled)
    }
}

impl fmt::Display for ExecutionObservationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Máquina de estados de durabilidade e idempotência para operações mutáveis (`ADR-XCF-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MutationOperationState {
    Received,
    Validated,
    Authorized,
    IntentDurable,
    EffectStarted,
    EffectConfirmed,
    ResultDurable,
    Responded,
    EffectUnknown,
    ReconciliationRequired,
    Reconciled,
}

impl MutationOperationState {
    /// Indica se o efeito externo pode ser iniciado (`ADR-XCF-005`: somente após `INTENT_DURABLE`).
    #[must_use]
    pub const fn allows_starting_effect(self) -> bool {
        matches!(self, Self::IntentDurable)
    }

    /// Indica se o estado representa incerteza que proíbe retry automático não idempotente (`XCT-IDEMP-008`).
    #[must_use]
    pub const fn forbids_automatic_retry(self) -> bool {
        matches!(self, Self::EffectUnknown | Self::ReconciliationRequired)
    }
}
