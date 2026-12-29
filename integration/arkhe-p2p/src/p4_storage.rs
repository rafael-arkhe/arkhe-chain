//! Contratos e interfaces do plano P4 (Armazenamento Distribuído) com cifragem AEAD
//! client-side obrigatória (`XChaCha20-Poly1305` + `BLAKE3-256`), pinning em IPFS Kubo
//! e verificação de provas de deal Filecoin em modo *fail-closed* (`I-07`, `I-08`,
//! `P2P-AC16`, `P2P-AC17`, `P2P-AC18`).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Versão canônica do envelope criptografado P4.
pub const ENVELOPE_VERSION: u8 = 1;

/// Identificador canônico do algoritmo AEAD obrigatório.
pub const AEAD_ALG_XCHACHA20_POLY1305: &str = "xchacha20-poly1305";

/// Tamanho da chave simétrica XChaCha20-Poly1305 (32 bytes / 256 bits).
pub const XCHACHA20_KEY_BYTES: usize = 32;

/// Tamanho do nonce estendido XChaCha20-Poly1305 (24 bytes / 192 bits).
pub const XCHACHA20_NONCE_BYTES: usize = 24;

/// Tamanho da tag de autenticação Poly1305 (16 bytes / 128 bits).
pub const POLY1305_TAG_BYTES: usize = 16;

/// Tamanho em bytes do digest BLAKE3-256.
pub const BLAKE3_DIGEST_BYTES: usize = 32;

/// Limite padrão de payload cifrado por operação (16 MiB).
pub const DEFAULT_MAX_STORAGE_BYTES: usize = 16 * 1024 * 1024;

/// Estado de pinning do ciphertext no nó IPFS Kubo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinStatus {
    /// Ciphertext gravado e explicitamente fixado via `/api/v0/pin/add`.
    Pinned,
    /// Ainda não fixado no armazenamento remoto.
    Unpinned,
    /// Operação de pinning rejeitada em modo *fail-closed*.
    Rejected,
}

/// Recibo retornado por um cliente IPFS Kubo após escrita e pinning verificados.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinReceipt {
    pub cid: String,
    pub pin_status: PinStatus,
    pub size_bytes: u64,
}

/// Posição de um nó irmão em uma prova de inclusão Merkle binária.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerkleSide {
    Left,
    Right,
}

/// Passo individual de uma prova de inclusão Merkle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleStep {
    /// Digest hexadecimal (64 chars lowercase) do nó irmão.
    pub sibling_hex: String,
    pub side: MerkleSide,
}

/// Prova criptográfica de inclusão do ciphertext (ou peça) na raiz declarada do deal Filecoin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    /// Digest hexadecimal (64 chars lowercase) da folha (ex.: `ciphertext_blake3`).
    pub leaf_blake3: String,
    /// Raiz Merkle hexadecimal esperada (64 chars lowercase).
    pub inclusion_root: String,
    /// Caminho de inclusão até a raiz.
    pub path: Vec<MerkleStep>,
}

/// Veredito explícito da verificação de prova Filecoin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DealVerdict {
    /// Deal ativo na rede, não punido (`SlashEpoch < 0`), `PieceCID` compatível e inclusão válida.
    Verified,
    /// Ausência de confirmação on-chain (deal pendente, `SectorStartEpoch <= 0` ou RPC indisponível).
    Hold,
    /// Prova inválida, `PieceCID` divergente, deal punido/expirado ou inclusão Merkle adulterada.
    Reject,
}

/// Parâmetros de consulta para verificação de deal Filecoin via Lotus/Boost JSON-RPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilecoinDealQuery {
    pub deal_id: u64,
    pub expected_piece_cid: String,
    pub expected_piece_size: Option<u64>,
    pub expected_provider: Option<String>,
    pub current_epoch: Option<i64>,
    pub inclusion_proof: Option<MerkleInclusionProof>,
}

/// Prova verificada de armazenamento em deal Filecoin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilecoinDealProof {
    pub deal_id: u64,
    pub piece_cid: String,
    pub piece_size: u64,
    pub provider: String,
    pub client: String,
    pub verified_deal: bool,
    pub sector_start_epoch: i64,
    pub end_epoch: i64,
    pub slash_epoch: i64,
    pub inclusion_root: String,
    pub verdict: DealVerdict,
}

/// Envelope canônico de armazenamento distribuído cifrado no cliente (P4).
///
/// Nenhum payload pode ser enviado ao IPFS sem cifragem AEAD (`XChaCha20-Poly1305`)
/// e digests `BLAKE3-256` distintos para ciphertext e plaintext (`I-07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedStorageEnvelope {
    pub version: u8,
    pub aead_alg: String,
    /// Nonce de 24 bytes codificado em hexadecimal lowercase (48 caracteres).
    pub nonce: String,
    /// Digest BLAKE3-256 hexadecimal lowercase (64 caracteres) do ciphertext autenticado.
    pub ciphertext_blake3: String,
    /// Digest BLAKE3-256 hexadecimal lowercase (64 caracteres) do plaintext original.
    pub plaintext_blake3: String,
    /// CID atribuído pelo nó IPFS Kubo após `/api/v0/add` + `/api/v0/pin/add`.
    pub cid: String,
    /// Estado de pinning confirmado no nó IPFS.
    pub pin_status: PinStatus,
    /// Prova de deal Filecoin verificada via Lotus/Boost JSON-RPC (quando ancorada).
    pub filecoin_deal_proof: Option<FilecoinDealProof>,
}

/// Erros *fail-closed* do contrato de armazenamento distribuído P4.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum P4StorageError {
    /// Violação de `I-07`: tentativa de upload sem cifragem AEAD client-side válida
    /// ou sem `plaintext_blake3`.
    #[error("FAIL_CLOSED: upload em texto claro proibido ({reason})")]
    PlaintextUploadForbidden { reason: String },

    /// Violação de `I-08` / `P2P-AC17`: divergência criptográfica BLAKE3-256
    /// entre o digest esperado e o digest calculado.
    #[error("FAIL_CLOSED: divergência de digest BLAKE3 ({context}: esperado {expected}, obtido {actual})")]
    DigestMismatch {
        context: &'static str,
        expected: String,
        actual: String,
    },

    /// Violação de `P2P-AC18`: prova de deal Filecoin ausente, pendente (`HOLD`)
    /// ou criptograficamente inválida (`REJECT`).
    #[error("FAIL_CLOSED: prova de deal Filecoin não verificada [{verdict:?}]: {reason}")]
    UnverifiedDealProof {
        verdict: DealVerdict,
        reason: String,
    },

    /// Envelope malformado (versão, algoritmo, nonce ou CID inválido).
    #[error("FAIL_CLOSED: envelope P4 inválido: {0}")]
    InvalidEnvelope(String),

    /// Falha de cifragem ou autenticação AEAD (`XChaCha20-Poly1305`).
    #[error("FAIL_CLOSED: falha de autenticação AEAD XChaCha20-Poly1305")]
    AeadFailure,

    /// Divergência entre o CID esperado e o CID retornado/fixado pelo IPFS Kubo.
    #[error("FAIL_CLOSED: divergência de CID (esperado {expected}, obtido {actual})")]
    CidMismatch { expected: String, actual: String },

    /// Falha ao confirmar pinning no nó IPFS Kubo.
    #[error("FAIL_CLOSED: falha de pinning IPFS: {0}")]
    PinFailed(String),

    /// Endpoint HTTP/RPC rejeitado pela `EndpointPolicy` ou URL inválida.
    #[error("FAIL_CLOSED: endpoint inválido ou bloqueado pela política: {0}")]
    InvalidEndpoint(String),

    /// Payload excede o limite configurado de bytes.
    #[error("FAIL_CLOSED: payload excede o limite máximo de {max_bytes} bytes")]
    PayloadTooLarge { max_bytes: usize },

    /// Resposta HTTP inesperada do endpoint Kubo ou Lotus.
    #[error("FAIL_CLOSED: status HTTP inesperado {0}")]
    HttpStatus(u16),

    /// Erro de transporte ou desserialização de resposta remota.
    #[error("FAIL_CLOSED: erro de transporte remoto: {0}")]
    Transport(String),
}

/// Contrato de cliente de escrita, pinning e leitura autenticada em IPFS Kubo (`P2P-AC16`, `P2P-AC17`).
#[async_trait]
pub trait IpfsPinningClient: Send + Sync {
    /// Envia e fixa o `ciphertext` já cifrado no IPFS Kubo, validando o envelope *fail-closed*
    /// antes de qualquer requisição de rede.
    async fn add_and_pin_encrypted(
        &self,
        envelope: &EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<PinReceipt, P4StorageError>;

    /// Baixa o ciphertext pelo `cid` do envelope e valida *fail-closed* o limite de bytes
    /// e o digest `BLAKE3-256` contra `envelope.ciphertext_blake3`.
    async fn fetch_verified_ciphertext(
        &self,
        envelope: &EncryptedStorageEnvelope,
    ) -> Result<Vec<u8>, P4StorageError>;
}

/// Contrato de verificador independente de provas de deal Filecoin via Lotus/Boost JSON-RPC (`P2P-AC18`).
#[async_trait]
pub trait FilecoinProofVerifier: Send + Sync {
    /// Verifica o deal na rede Filecoin e a prova de inclusão Merkle associada ao envelope.
    /// Deve falhar fechado com `P4StorageError::UnverifiedDealProof` (`Hold` ou `Reject`)
    /// sempre que não houver prova verificável.
    async fn verify_deal_proof(
        &self,
        envelope: &EncryptedStorageEnvelope,
        query: &FilecoinDealQuery,
    ) -> Result<FilecoinDealProof, P4StorageError>;
}
