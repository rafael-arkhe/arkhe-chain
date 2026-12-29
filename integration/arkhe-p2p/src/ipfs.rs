//! Contratos e portas da Fase 4A (P4): envelope AEAD client-side
//! (`XChaCha20-Poly1305` + `BLAKE3`), pinning IPFS Kubo e verificação
//! fail-closed de deals Filecoin (até a Fase 4B Lotus/Boost).

use crate::{EndpointPolicy, Error, Limits};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Algoritmo AEAD canônico exigido para todo upload IPFS na Fase 4A.
pub const AEAD_ALGORITHM_XCHACHA20_POLY1305: &str = "xchacha20-poly1305";

/// Versão canônica do envelope criptografado `EncryptedBlobEnvelope`.
pub const ENVELOPE_VERSION_V1: u8 = 1;

/// Domínio canônico vinculado ao AAD em todas as operações AEAD v1.
pub const ENVELOPE_AAD_DOMAIN_V1: &[u8] = b"arkhe-p2p:aead:v1:xchacha20-poly1305";

/// Tamanho em bytes da chave simétrica XChaCha20-Poly1305.
pub const AEAD_KEY_BYTES: usize = 32;

/// Tamanho em bytes do nonce XChaCha20-Poly1305 (192 bits).
pub const AEAD_NONCE_BYTES: usize = 24;

/// Tamanho mínimo da tag de autenticação Poly1305 (128 bits).
pub const AEAD_TAG_BYTES: usize = 16;

/// Chave simétrica de 256 bits para cifragem AEAD client-side.
/// Redige material de chave em `Debug` e zera memória em `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct AeadKey {
    bytes: [u8; AEAD_KEY_BYTES],
}

impl AeadKey {
    /// Constrói uma chave AEAD validada, rejeitando chaves triviais zeradas (fail-closed).
    pub fn new(bytes: [u8; AEAD_KEY_BYTES]) -> Result<Self, Error> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(Error::InvalidInput);
        }
        Ok(Self { bytes })
    }

    /// Acesso somente leitura aos 32 bytes da chave.
    pub fn as_bytes(&self) -> &[u8; AEAD_KEY_BYTES] {
        &self.bytes
    }
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadKey([REDACTED])")
    }
}

impl Drop for AeadKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Envelope criptografado client-side com compromissos BLAKE3 de ciphertext e plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBlobEnvelope {
    pub version: u8,
    pub algorithm: String,
    pub nonce: [u8; AEAD_NONCE_BYTES],
    pub ciphertext: Vec<u8>,
    pub ciphertext_blake3: [u8; 32],
    pub plaintext_blake3: [u8; 32],
    pub plaintext_len: u64,
    #[serde(default)]
    pub aad: Vec<u8>,
}

/// Descritor de verificação sem payload de ciphertext embutido, usado para recuperar e
/// decifrar um CID previamente pinado no IPFS Kubo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBlobDescriptor {
    pub version: u8,
    pub algorithm: String,
    pub nonce: [u8; AEAD_NONCE_BYTES],
    pub ciphertext_blake3: [u8; 32],
    pub plaintext_blake3: [u8; 32],
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    #[serde(default)]
    pub aad: Vec<u8>,
}

impl From<&EncryptedBlobEnvelope> for EncryptedBlobDescriptor {
    fn from(envelope: &EncryptedBlobEnvelope) -> Self {
        Self {
            version: envelope.version,
            algorithm: envelope.algorithm.clone(),
            nonce: envelope.nonce,
            ciphertext_blake3: envelope.ciphertext_blake3,
            plaintext_blake3: envelope.plaintext_blake3,
            plaintext_len: envelope.plaintext_len,
            ciphertext_len: envelope.ciphertext.len() as u64,
            aad: envelope.aad.clone(),
        }
    }
}

/// Recibo verificável de pinning no IPFS Kubo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpfsPinReceipt {
    pub cid: String,
    pub pinned: bool,
    pub ciphertext_blake3: [u8; 32],
    pub plaintext_blake3: [u8; 32],
    pub ciphertext_len: u64,
    pub plaintext_len: u64,
}

/// Resultado de upload cifrado + pinning confirmado no IPFS Kubo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedEncryptedBlob {
    pub receipt: IpfsPinReceipt,
    pub descriptor: EncryptedBlobDescriptor,
}

/// Porta hexagonal de escrita/leitura cifrada e pinning em IPFS Kubo.
/// Não expõe nenhum caminho de escrita em plaintext (Invariantes I-07 e I-08).
#[async_trait]
pub trait IpfsPinningPort: Send + Sync {
    /// Cifra `plaintext` client-side (XChaCha20-Poly1305 + BLAKE3), envia exclusivamente
    /// o ciphertext para `/api/v0/add` e confirma o pin via `/api/v0/pin/add`.
    async fn upload_and_pin_plaintext(
        &self,
        plaintext: &[u8],
        key: &AeadKey,
        aad: &[u8],
    ) -> Result<PinnedEncryptedBlob, Error>;

    /// Valida o envelope pré-cifrado, envia exclusivamente o ciphertext para `/api/v0/add`
    /// e confirma o pin via `/api/v0/pin/add`.
    async fn pin_encrypted_blob(
        &self,
        envelope: &EncryptedBlobEnvelope,
    ) -> Result<IpfsPinReceipt, Error>;

    /// Recupera o ciphertext via `/api/v0/cat`, valida `ciphertext_blake3`, autentica/decifra
    /// com XChaCha20-Poly1305 e valida `plaintext_blake3` antes de retornar qualquer byte.
    async fn fetch_and_decrypt(
        &self,
        cid: &str,
        descriptor: &EncryptedBlobDescriptor,
        key: &AeadKey,
    ) -> Result<Vec<u8>, Error>;
}

/// Requisição de verificação de deal Filecoin (Fase 4B — Lotus/Boost).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilecoinDealVerificationRequest {
    pub cid: String,
    pub deal_id: String,
    pub piece_cid: String,
}

/// Recibo de verificação criptográfica de deal Filecoin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilecoinDealVerificationReceipt {
    pub cid: String,
    pub deal_id: String,
    pub piece_cid: String,
    pub verified_epoch: u64,
    pub deal_verified: bool,
}

/// Porta de verificação de deals Filecoin.
/// Na Fase 4A permanece estritamente fail-closed (`P2P-AC18`) até a integração Lotus/Boost (Fase 4B).
pub trait FilecoinDealVerifierPort: Send + Sync {
    /// Verifica se o adaptador de provas Filecoin está configurado.
    fn ensure_configured(&self) -> Result<(), Error>;

    /// Verifica inclusão criptográfica de um deal Filecoin.
    /// Nunca deve simular `deal_verified = true` na ausência de provas reais.
    fn verify_deal(
        &self,
        request: &FilecoinDealVerificationRequest,
    ) -> Result<FilecoinDealVerificationReceipt, Error>;
}

/// Implementação padrão fail-closed da Fase 4A para `FilecoinDealVerifierPort`.
/// Rejeita explicitamente todas as verificações sem qualquer mock ou fallback otimista.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedFilecoinDealVerifier;

impl FilecoinDealVerifierPort for FailClosedFilecoinDealVerifier {
    fn ensure_configured(&self) -> Result<(), Error> {
        Err(Error::FilecoinVerifierNotConfigured)
    }

    fn verify_deal(
        &self,
        request: &FilecoinDealVerificationRequest,
    ) -> Result<FilecoinDealVerificationReceipt, Error> {
        Err(Error::UnverifiedFilecoinDeal {
            deal_id: request.deal_id.clone(),
            reason: "FilecoinVerifierNotConfigured: Phase 4B Lotus/Boost inclusion proof adapter pending",
        })
    }
}

/// Configuração do cliente IPFS Kubo para a Fase 4A.
#[derive(Clone, Debug)]
pub struct IpfsKuboConfig {
    pub api_url: url::Url,
    pub policy: EndpointPolicy,
    pub limits: Limits,
}
