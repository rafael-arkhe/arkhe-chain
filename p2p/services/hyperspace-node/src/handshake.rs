//! Contrato do protocolo de handshake binário P2P v2 (`P2pHandshakeV2`) e controle de conexões por IP.
//!
//! Impõe quadro binário de tamanho fixo (128 bytes <= 256 bytes) autenticado por Ed25519
//! sob timeout de 2 segundos antes de qualquer alocação de frame JSON de até 4 MiB.

use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;

/// Prefixo mágico de 4 bytes que identifica o protocolo P2P v2.
pub const HANDSHAKE_V2_MAGIC: [u8; 4] = *b"AKH2";

/// Versão canônica do handshake binário P2P v2.
pub const HANDSHAKE_V2_VERSION: u8 = 2;

/// Tamanho exato do quadro binário de handshake P2P v2 na rede (128 bytes).
/// Layout big-endian:
/// - `magic` (4B) + `version` (1B) + `flags` (1B) + `reserved` (2B)
/// - `sender_pubkey` (32B)
/// - `timestamp_secs` (8B)
/// - `nonce` (16B)
/// - `signature` (64B)
pub const HANDSHAKE_V2_FRAME_LEN: usize = 128;

/// Limite máximo absoluto de bytes pré-autenticação (256 bytes).
pub const MAX_HANDSHAKE_BYTES: usize = 256;

/// Tempo limite padrão para conclusão do handshake binário v2 (2 segundos).
pub const HANDSHAKE_V2_TIMEOUT: Duration = Duration::from_secs(2);

/// Limite padrão de conexões TCP concorrentes por endereço IP.
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 8;

/// Limite global padrão de conexões TCP concorrentes aceitas pelo listener.
pub const DEFAULT_MAX_TOTAL_CONNECTIONS: usize = 128;

/// Erros tipados do handshake binário P2P v2 e do controle de conexões por IP.
#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("erro de I/O durante o handshake binário P2P v2: {0}")]
    Io(#[from] std::io::Error),
    #[error("tempo limite excedido no handshake binário P2P v2 após {0:?}")]
    Timeout(Duration),
    #[error("cabeçalho mágico inválido no handshake P2P v2 (protocolo legado rejeitado)")]
    InvalidMagic,
    #[error("versão de handshake P2P não suportada: {0}")]
    UnsupportedVersion(u8),
    #[error("flags ou bytes reservados inválidos no handshake P2P v2")]
    InvalidFlags,
    #[error("nonce nulo rejeitado no handshake P2P v2")]
    ZeroNonce,
    #[error("chave pública Ed25519 inválida no handshake P2P v2")]
    InvalidPublicKey,
    #[error("assinatura Ed25519 inválida no handshake P2P v2")]
    InvalidSignature,
    #[error("timestamp do handshake P2P v2 fora da janela temporal permitida")]
    TimestampOutOfWindow,
    #[error("remetente não autorizado na ACL fail-closed durante o handshake P2P v2")]
    Unauthorized,
    #[error("limite de taxa excedido durante o handshake P2P v2")]
    RateLimited,
    #[error("limite de conexões concorrentes por IP atingido para {0}")]
    IpLimitExceeded(IpAddr),
}

/// Quadro binário de tamanho fixo (128 bytes) exigido na abertura de toda conexão P2P v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pHandshakeV2 {
    pub version: u8,
    pub sender_pubkey: [u8; 32],
    pub timestamp_secs: u64,
    pub nonce: [u8; 16],
    pub signature: [u8; 64],
}

/// Contrato de validação fail-closed para admissão de conexões P2P v2 na borda.
pub trait P2pHandshakeValidator: Send + Sync {
    /// Valida ACL, rate limit e autenticidade do quadro [`P2pHandshakeV2`] antes de alocar frames de 4 MiB.
    fn validate_handshake(
        &self,
        handshake: &P2pHandshakeV2,
        now_secs: u64,
    ) -> Result<[u8; 32], HandshakeError>;
}
