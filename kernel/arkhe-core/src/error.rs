use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("evidence unavailable")]
    EvidenceUnavailable,
    #[error("authorization rejected: {0}")]
    AuthorizationRejected(String),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreCompatError {
    #[error("invalid digest length: expected 32, got {0}")]
    InvalidDigestLength(usize),
    #[error("hex decode error: {0}")]
    HexDecode(String),
    #[error("canonical CBOR serialization error: {0}")]
    Serialization(String),
    #[error("canonical CBOR deserialization error: {0}")]
    Deserialization(String),
}
