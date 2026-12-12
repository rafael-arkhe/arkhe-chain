use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ArkheError {
    #[error("Configuration error: {0}")]
    ConfigError(String),
    #[error("Verification failed: {0}")]
    VerificationFailed(String),
    #[error("Build pipeline error: {0}")]
    BuildError(String),
    #[error("Module error: {0}")]
    ModuleError(String),
    #[error("Wormgraph error: {0}")]
    WormgraphError(String),
}
