//! Normalização de recibos e verificação offline de inclusão, sem autenticação de provedor.
//! A verificação opcional de fixture NRAS é explícita e nunca trata um JWT puro como sucesso.
pub mod adapters;
pub mod attestation;
pub mod proof;
pub mod types;

/// Rótulo normativo para adaptadores sintéticos restritos exclusivamente a testes.
pub const SYNTHETIC_TEST_ONLY: &str = "SYNTHETIC_TEST_ONLY";

/// Modo de execução do guarda de produção (default *fail-closed* em `Production`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExecutionEnvironment {
    /// Modo de produção (padrão): bloqueia qualquer adaptador sintético.
    #[default]
    Production,
    /// Modo explícito apenas para testes com adaptadores sintéticos.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    SyntheticTestOnly,
}

/// Guarda de runtime *fail-closed* que impede o uso de adaptadores sintéticos em produção.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProductionGuard {
    environment: ExecutionEnvironment,
}

impl ProductionGuard {
    /// Cria um guarda em modo produção (*fail-closed*).
    pub const fn production() -> Self {
        Self {
            environment: ExecutionEnvironment::Production,
        }
    }

    /// Cria um guarda explícito permitindo adaptadores `SYNTHETIC_TEST_ONLY` apenas em testes.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub const fn synthetic_test_only() -> Self {
        Self {
            environment: ExecutionEnvironment::SyntheticTestOnly,
        }
    }

    /// Retorna o modo de execução configurado.
    pub const fn environment(&self) -> ExecutionEnvironment {
        self.environment
    }

    /// Indica se o guarda está em modo produção (*fail-closed*).
    pub const fn is_production(&self) -> bool {
        matches!(self.environment, ExecutionEnvironment::Production)
    }

    /// Valida se o adaptador sintético pode executar sob este guarda.
    /// Em modo produção (default), sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn ensure_synthetic_allowed(
        &self,
        adapter: &'static str,
        reason: &'static str,
    ) -> Result<(), Error> {
        if self.is_production() {
            return Err(Error::SyntheticAdapterBlocked {
                adapter,
                status: SYNTHETIC_TEST_ONLY,
                reason,
            });
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid receipt: {0}")]
    InvalidReceipt(&'static str),
    #[error("invalid attestation: {0}")]
    InvalidAttestation(&'static str),
    #[error("FAIL_CLOSED: adaptador sintético `{adapter}` ({status}) bloqueado em modo produção: {reason}")]
    SyntheticAdapterBlocked {
        adapter: &'static str,
        status: &'static str,
        reason: &'static str,
    },
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
    #[error("MMR error: {0}")]
    Mmr(String),
    #[error("proof does not match the trusted checkpoint or committed content")]
    InvalidProof,
}
