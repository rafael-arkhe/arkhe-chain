//! Contratos e implementação do plano P4 (Armazenamento Distribuído) com cifragem AEAD
//! client-side obrigatória (`XChaCha20-Poly1305` + `BLAKE3-256`), pinning real em IPFS Kubo
//! e verificação de provas de deal Filecoin em modo *fail-closed* (`I-07`, `I-08`,
//! `P2P-AC16`, `P2P-AC17`, `P2P-AC18`).

use crate::EndpointPolicy;
use async_trait::async_trait;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use futures_util::TryStreamExt;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use subtle::ConstantTimeEq;
use url::Url;

/// Versão canônica do envelope criptografado P4.
pub const ENVELOPE_VERSION: u8 = 1;

/// Prefixo mágico canônico para enquadramento binário de chunks P4 persistidos no `omninode`.
///
/// Layout wire: `P4_CHUNK_FRAME_MAGIC (8 bytes) || envelope_json_len (u32 BE) || envelope_json || ciphertext`.
pub const P4_CHUNK_FRAME_MAGIC: &[u8; 8] = b"ARKP4V1\0";

/// Variável de ambiente que habilita explicitamente o adaptador Filecoin Fase 4B (Lotus/Boost).
///
/// Por invariante *fail-closed*, permanece desabilitado (`false`) por padrão até configuração
/// explícita de endpoint Lotus/Boost validado pela `EndpointPolicy`.
pub const FILECOIN_PHASE4B_ENABLED_ENV: &str = "ARKHE_P4_FILECOIN_PHASE4B_ENABLED";

/// Variável de ambiente com a URL JSON-RPC do nó Lotus/Boost na Fase 4B.
pub const FILECOIN_PHASE4B_RPC_URL_ENV: &str = "ARKHE_P4_FILECOIN_LOTUS_RPC_URL";

/// Variável de ambiente opcional com o token Bearer para o endpoint Lotus/Boost na Fase 4B.
pub const FILECOIN_PHASE4B_TOKEN_ENV: &str = "ARKHE_P4_FILECOIN_LOTUS_TOKEN";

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

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MERKLE_NODE_DOMAIN: &[u8] = b"arkhe-p4-merkle-node-v1";
const FILECOIN_COMMP_PREFIX: &str = "baga6ea4seaq";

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
    #[error(
        "FAIL_CLOSED: divergência de digest BLAKE3 ({context}: esperado {expected}, obtido {actual})"
    )]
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

// ---------------------------------------------------------------------------
// Auxiliares criptográficos, AAD e validação fail-closed (I-07 / I-08)
// ---------------------------------------------------------------------------

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !is_lower_hex(value) {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(value, &mut out).ok()?;
    Some(out)
}

fn is_valid_cid_token(cid: &str) -> bool {
    !cid.is_empty()
        && cid.len() <= 256
        && !cid.contains("..")
        && cid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_filecoin_piece_cid(piece_cid: &str) -> bool {
    piece_cid.starts_with(FILECOIN_COMMP_PREFIX)
        && piece_cid.len() >= 40
        && piece_cid.len() <= 128
        && piece_cid
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'))
}

fn canonical_aead_aad(plaintext_blake3: &str) -> Vec<u8> {
    format!("arkhe-p4-v{ENVELOPE_VERSION}|{AEAD_ALG_XCHACHA20_POLY1305}|{plaintext_blake3}")
        .into_bytes()
}

/// Bloqueia explicitamente qualquer tentativa de upload de payload em texto claro (`I-07`).
pub fn reject_raw_plaintext_upload(_raw_plaintext: &[u8]) -> Result<(), P4StorageError> {
    Err(P4StorageError::PlaintextUploadForbidden {
        reason: "upload direto em texto claro proibido; cifre o payload com XChaCha20-Poly1305 antes do envio".to_string(),
    })
}

/// Cifra `plaintext` no cliente com `XChaCha20-Poly1305` usando nonce aleatório seguro (24 bytes)
/// e produz o `EncryptedStorageEnvelope` com digests `BLAKE3-256` de ciphertext e plaintext.
pub fn seal_encrypted_payload(
    key: &[u8; XCHACHA20_KEY_BYTES],
    plaintext: &[u8],
) -> Result<(EncryptedStorageEnvelope, Vec<u8>), P4StorageError> {
    let mut nonce = [0u8; XCHACHA20_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    seal_encrypted_payload_with_nonce(key, &nonce, plaintext)
}

/// Cifra `plaintext` no cliente com `XChaCha20-Poly1305` usando um `nonce` explícito de 24 bytes
/// (útil para vetores determinísticos e paridade cruzada Rust/TypeScript).
pub fn seal_encrypted_payload_with_nonce(
    key: &[u8; XCHACHA20_KEY_BYTES],
    nonce: &[u8; XCHACHA20_NONCE_BYTES],
    plaintext: &[u8],
) -> Result<(EncryptedStorageEnvelope, Vec<u8>), P4StorageError> {
    let plaintext_hash = blake3::hash(plaintext);
    let plaintext_blake3 = hex::encode(plaintext_hash.as_bytes());
    let aad = canonical_aead_aad(&plaintext_blake3);

    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| P4StorageError::AeadFailure)?;

    let ciphertext_hash = blake3::hash(&ciphertext);
    let ciphertext_blake3 = hex::encode(ciphertext_hash.as_bytes());

    let envelope = EncryptedStorageEnvelope {
        version: ENVELOPE_VERSION,
        aead_alg: AEAD_ALG_XCHACHA20_POLY1305.to_string(),
        nonce: hex::encode(nonce),
        ciphertext_blake3,
        plaintext_blake3,
        cid: String::new(),
        pin_status: PinStatus::Unpinned,
        filecoin_deal_proof: None,
    };

    Ok((envelope, ciphertext))
}

/// Valida *fail-closed* que o envelope e o ciphertext cumprem `I-07` e `I-08` antes de qualquer
/// upload/pinning ou decifragem.
pub fn validate_encrypted_upload_envelope(
    envelope: &EncryptedStorageEnvelope,
    ciphertext: &[u8],
) -> Result<(), P4StorageError> {
    if envelope.version != ENVELOPE_VERSION {
        return Err(P4StorageError::InvalidEnvelope(format!(
            "versão de envelope não suportada: {} (esperada {})",
            envelope.version, ENVELOPE_VERSION
        )));
    }
    if envelope.aead_alg != AEAD_ALG_XCHACHA20_POLY1305 {
        return Err(P4StorageError::PlaintextUploadForbidden {
            reason: format!(
                "algoritmo AEAD inválido ou ausente: '{}' (obrigatório '{}')",
                envelope.aead_alg, AEAD_ALG_XCHACHA20_POLY1305
            ),
        });
    }
    if decode_hex_fixed::<XCHACHA20_NONCE_BYTES>(&envelope.nonce).is_none() {
        return Err(P4StorageError::PlaintextUploadForbidden {
            reason: "nonce XChaCha20-Poly1305 ausente ou malformado (esperados 48 chars hex)"
                .to_string(),
        });
    }
    let plaintext_digest = decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(&envelope.plaintext_blake3)
        .ok_or_else(|| P4StorageError::PlaintextUploadForbidden {
            reason: "plaintext_blake3 ausente ou malformado (esperados 64 chars hex)".to_string(),
        })?;
    let expected_ct_digest = decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(&envelope.ciphertext_blake3)
        .ok_or_else(|| {
        P4StorageError::InvalidEnvelope(
            "ciphertext_blake3 ausente ou malformado (esperados 64 chars hex)".to_string(),
        )
    })?;

    if bool::from(expected_ct_digest.ct_eq(&plaintext_digest)) {
        return Err(P4StorageError::PlaintextUploadForbidden {
            reason: "ciphertext_blake3 coincide com plaintext_blake3 (payload não cifrado)"
                .to_string(),
        });
    }
    if ciphertext.len() < POLY1305_TAG_BYTES {
        return Err(P4StorageError::PlaintextUploadForbidden {
            reason: format!(
                "ciphertext com {} bytes é menor que a tag Poly1305 obrigatória de {} bytes",
                ciphertext.len(),
                POLY1305_TAG_BYTES
            ),
        });
    }

    let actual_ct_hash = blake3::hash(ciphertext);
    if bool::from(actual_ct_hash.as_bytes().ct_eq(&plaintext_digest)) {
        return Err(P4StorageError::PlaintextUploadForbidden {
            reason: "bytes fornecidos correspondem ao plaintext sem cifragem AEAD".to_string(),
        });
    }
    if !bool::from(actual_ct_hash.as_bytes().ct_eq(&expected_ct_digest)) {
        return Err(P4StorageError::DigestMismatch {
            context: "ciphertext",
            expected: envelope.ciphertext_blake3.clone(),
            actual: hex::encode(actual_ct_hash.as_bytes()),
        });
    }

    Ok(())
}

/// Verifica integridade BLAKE3 do ciphertext, decifra via `XChaCha20-Poly1305` com AAD canônico
/// e verifica integridade BLAKE3 do plaintext resultante (`I-07`, `I-08`).
pub fn open_encrypted_payload(
    key: &[u8; XCHACHA20_KEY_BYTES],
    envelope: &EncryptedStorageEnvelope,
    ciphertext: &[u8],
) -> Result<Vec<u8>, P4StorageError> {
    validate_encrypted_upload_envelope(envelope, ciphertext)?;

    let nonce = decode_hex_fixed::<XCHACHA20_NONCE_BYTES>(&envelope.nonce)
        .ok_or_else(|| P4StorageError::InvalidEnvelope("nonce inválido".to_string()))?;
    let expected_pt_digest = decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(&envelope.plaintext_blake3)
        .ok_or_else(|| P4StorageError::InvalidEnvelope("plaintext_blake3 inválido".to_string()))?;
    let aad = canonical_aead_aad(&envelope.plaintext_blake3);

    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| P4StorageError::AeadFailure)?;

    let actual_pt_hash = blake3::hash(&plaintext);
    if !bool::from(actual_pt_hash.as_bytes().ct_eq(&expected_pt_digest)) {
        return Err(P4StorageError::DigestMismatch {
            context: "plaintext",
            expected: envelope.plaintext_blake3.clone(),
            actual: hex::encode(actual_pt_hash.as_bytes()),
        });
    }

    Ok(plaintext)
}

/// Combina dois nós Merkle de 32 bytes com separação de domínio `arkhe-p4-merkle-node-v1`.
pub fn hash_merkle_pair(
    left: &[u8; BLAKE3_DIGEST_BYTES],
    right: &[u8; BLAKE3_DIGEST_BYTES],
) -> [u8; BLAKE3_DIGEST_BYTES] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_NODE_DOMAIN);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Verifica uma prova de inclusão Merkle binária contra a folha esperada (`ciphertext_blake3`).
pub fn verify_merkle_inclusion_proof(
    proof: &MerkleInclusionProof,
    expected_leaf_blake3: &str,
) -> Result<(), P4StorageError> {
    let expected_leaf =
        decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(expected_leaf_blake3).ok_or_else(|| {
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: "ciphertext_blake3 do envelope inválido para prova de inclusão".to_string(),
            }
        })?;
    let leaf = decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(&proof.leaf_blake3).ok_or_else(|| {
        P4StorageError::UnverifiedDealProof {
            verdict: DealVerdict::Reject,
            reason: "leaf_blake3 da prova Merkle malformado".to_string(),
        }
    })?;
    if !bool::from(leaf.ct_eq(&expected_leaf)) {
        return Err(P4StorageError::UnverifiedDealProof {
            verdict: DealVerdict::Reject,
            reason: "leaf_blake3 da prova Merkle não corresponde ao ciphertext_blake3 do envelope"
                .to_string(),
        });
    }
    let expected_root =
        decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(&proof.inclusion_root).ok_or_else(|| {
            P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: "inclusion_root malformada (esperados 64 chars hex)".to_string(),
            }
        })?;

    let mut current = leaf;
    for step in &proof.path {
        let sibling =
            decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(&step.sibling_hex).ok_or_else(|| {
                P4StorageError::UnverifiedDealProof {
                    verdict: DealVerdict::Reject,
                    reason: "sibling_hex malformado no caminho Merkle".to_string(),
                }
            })?;
        current = match step.side {
            MerkleSide::Left => hash_merkle_pair(&sibling, &current),
            MerkleSide::Right => hash_merkle_pair(&current, &sibling),
        };
    }

    if !bool::from(current.ct_eq(&expected_root)) {
        return Err(P4StorageError::UnverifiedDealProof {
            verdict: DealVerdict::Reject,
            reason: format!(
                "raiz Merkle recalculada ({}) diverge da inclusion_root declarada ({})",
                hex::encode(current),
                proof.inclusion_root
            ),
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Adaptador HTTP real para IPFS Kubo (/api/v0/add, /api/v0/pin/add, /api/v0/cat)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct KuboAddResponse {
    #[serde(rename = "Hash")]
    hash: String,
    #[serde(rename = "Size")]
    size: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KuboPinAddResponse {
    #[serde(rename = "Pins")]
    pins: Option<Vec<String>>,
}

/// Cliente HTTP real para a API RPC do IPFS Kubo (`/api/v0/add`, `/api/v0/pin/add`, `/api/v0/cat`).
#[derive(Clone, Debug)]
pub struct KuboIpfsClient {
    base_url: Url,
    http: reqwest::Client,
    max_bytes: usize,
}

impl KuboIpfsClient {
    /// Cria um cliente Kubo validando o endpoint contra `EndpointPolicy` e desabilitando redirects.
    pub fn new(
        base_url: &str,
        policy: EndpointPolicy,
        max_bytes: usize,
    ) -> Result<Self, P4StorageError> {
        if max_bytes == 0 || max_bytes > DEFAULT_MAX_STORAGE_BYTES {
            return Err(P4StorageError::InvalidEndpoint(format!(
                "max_bytes inválido: {max_bytes}"
            )));
        }
        let parsed = Url::parse(base_url)
            .map_err(|e| P4StorageError::InvalidEndpoint(format!("URL Kubo inválida: {e}")))?;
        if !policy.allows(&parsed, false) {
            return Err(P4StorageError::InvalidEndpoint(format!(
                "endpoint Kubo rejeitado pela EndpointPolicy: {base_url}"
            )));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .map_err(|e| P4StorageError::Transport(e.to_string()))?;

        Ok(Self {
            base_url: parsed,
            http,
            max_bytes,
        })
    }

    fn endpoint_url(&self, path: &str, query: &[(&str, &str)]) -> Result<Url, P4StorageError> {
        let mut url = self
            .base_url
            .join(path)
            .map_err(|e| P4StorageError::InvalidEndpoint(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn build_multipart_body(boundary: &str, ciphertext: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(ciphertext.len() + 256);
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"file\"; filename=\"encrypted.bin\"\r\n",
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(ciphertext);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        body
    }
}

#[async_trait]
impl IpfsPinningClient for KuboIpfsClient {
    async fn add_and_pin_encrypted(
        &self,
        envelope: &EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<PinReceipt, P4StorageError> {
        // 1. Fail-closed antes de qualquer chamada de rede (`I-07`).
        validate_encrypted_upload_envelope(envelope, ciphertext)?;
        if ciphertext.len() > self.max_bytes {
            return Err(P4StorageError::PayloadTooLarge {
                max_bytes: self.max_bytes,
            });
        }

        // 2. POST /api/v0/add?pin=true&cid-version=1
        let add_url = self.endpoint_url("/api/v0/add", &[("pin", "true"), ("cid-version", "1")])?;
        let boundary = format!("ArkheP4Boundary{}", &envelope.ciphertext_blake3[..16]);
        let body = Self::build_multipart_body(&boundary, ciphertext);

        let add_resp = self
            .http
            .post(add_url)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
            .map_err(|e| P4StorageError::Transport(e.to_string()))?;

        if !add_resp.status().is_success() {
            return Err(P4StorageError::HttpStatus(add_resp.status().as_u16()));
        }

        let add_bytes = add_resp
            .bytes()
            .await
            .map_err(|e| P4StorageError::Transport(e.to_string()))?;
        let parsed_add: KuboAddResponse = serde_json::from_slice(&add_bytes).map_err(|e| {
            P4StorageError::Transport(format!("resposta /api/v0/add inválida: {e}"))
        })?;

        if !is_valid_cid_token(&parsed_add.hash) {
            return Err(P4StorageError::PinFailed(format!(
                "CID retornado por /api/v0/add é inválido: '{}'",
                parsed_add.hash
            )));
        }
        if !envelope.cid.is_empty() && envelope.cid != parsed_add.hash {
            return Err(P4StorageError::CidMismatch {
                expected: envelope.cid.clone(),
                actual: parsed_add.hash,
            });
        }

        // 3. Confirmação explícita via POST /api/v0/pin/add?arg=<cid>
        let pin_url = self.endpoint_url("/api/v0/pin/add", &[("arg", &parsed_add.hash)])?;
        let pin_resp = self
            .http
            .post(pin_url)
            .send()
            .await
            .map_err(|e| P4StorageError::Transport(e.to_string()))?;

        if !pin_resp.status().is_success() {
            return Err(P4StorageError::HttpStatus(pin_resp.status().as_u16()));
        }

        let pin_bytes = pin_resp
            .bytes()
            .await
            .map_err(|e| P4StorageError::Transport(e.to_string()))?;
        let parsed_pin: KuboPinAddResponse = serde_json::from_slice(&pin_bytes).map_err(|e| {
            P4StorageError::Transport(format!("resposta /api/v0/pin/add inválida: {e}"))
        })?;

        let pinned_list = parsed_pin.pins.unwrap_or_default();
        if !pinned_list.iter().any(|c| c == &parsed_add.hash) {
            return Err(P4StorageError::PinFailed(format!(
                "CID {} não confirmado na lista Pins de /api/v0/pin/add",
                parsed_add.hash
            )));
        }

        let size_bytes = parsed_add
            .size
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(ciphertext.len() as u64);

        Ok(PinReceipt {
            cid: parsed_add.hash,
            pin_status: PinStatus::Pinned,
            size_bytes,
        })
    }

    async fn fetch_verified_ciphertext(
        &self,
        envelope: &EncryptedStorageEnvelope,
    ) -> Result<Vec<u8>, P4StorageError> {
        if envelope.version != ENVELOPE_VERSION
            || envelope.aead_alg != AEAD_ALG_XCHACHA20_POLY1305
            || !is_valid_cid_token(&envelope.cid)
        {
            return Err(P4StorageError::InvalidEnvelope(
                "envelope sem CID válido ou metadados AEAD obrigatórios".to_string(),
            ));
        }
        let expected_ct_digest = decode_hex_fixed::<BLAKE3_DIGEST_BYTES>(
            &envelope.ciphertext_blake3,
        )
        .ok_or_else(|| P4StorageError::InvalidEnvelope("ciphertext_blake3 inválido".to_string()))?;

        let cat_url = self.endpoint_url("/api/v0/cat", &[("arg", &envelope.cid)])?;
        let resp = self
            .http
            .post(cat_url)
            .send()
            .await
            .map_err(|e| P4StorageError::Transport(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(P4StorageError::HttpStatus(resp.status().as_u16()));
        }

        let mut stream = resp.bytes_stream();
        let mut collected = Vec::new();
        while let Some(chunk) = stream
            .try_next()
            .await
            .map_err(|e| P4StorageError::Transport(e.to_string()))?
        {
            if collected.len().saturating_add(chunk.len()) > self.max_bytes {
                return Err(P4StorageError::PayloadTooLarge {
                    max_bytes: self.max_bytes,
                });
            }
            collected.extend_from_slice(&chunk);
        }

        // Verificação criptográfica obrigatória BLAKE3-256 (`I-08`, `P2P-AC17`).
        let actual_ct_hash = blake3::hash(&collected);
        if !bool::from(actual_ct_hash.as_bytes().ct_eq(&expected_ct_digest)) {
            return Err(P4StorageError::DigestMismatch {
                context: "ciphertext_download",
                expected: envelope.ciphertext_blake3.clone(),
                actual: hex::encode(actual_ct_hash.as_bytes()),
            });
        }

        Ok(collected)
    }
}

// ---------------------------------------------------------------------------
// Verificador real de prova de deal Filecoin (Lotus / Boost JSON-RPC)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<JsonRpcErrorObject>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcErrorObject {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct LotusMarketDeal {
    #[serde(rename = "Proposal")]
    proposal: LotusDealProposal,
    #[serde(rename = "State")]
    state: LotusDealState,
}

#[derive(Debug, Deserialize)]
struct LotusDealProposal {
    #[serde(rename = "PieceCID")]
    piece_cid: LotusCidLink,
    #[serde(rename = "PieceSize")]
    piece_size: u64,
    #[serde(rename = "VerifiedDeal")]
    verified_deal: bool,
    #[serde(rename = "Client")]
    client: String,
    #[serde(rename = "Provider")]
    provider: String,
    #[serde(rename = "EndEpoch")]
    end_epoch: i64,
}

#[derive(Debug, Deserialize)]
struct LotusCidLink {
    #[serde(rename = "/")]
    slash: String,
}

#[derive(Debug, Deserialize)]
struct LotusDealState {
    #[serde(rename = "SectorStartEpoch")]
    sector_start_epoch: i64,
    #[serde(rename = "SlashEpoch")]
    slash_epoch: i64,
}

/// Verificador real de provas de deal Filecoin via Lotus/Boost JSON-RPC
/// (`Filecoin.StateMarketStorageDeal`) + validação de `PieceCID` e prova de inclusão Merkle (`P2P-AC18`).
#[derive(Clone, Debug)]
pub struct LotusFilecoinProofVerifier {
    rpc_url: Url,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

impl LotusFilecoinProofVerifier {
    pub fn new(
        rpc_url: &str,
        policy: EndpointPolicy,
        bearer_token: Option<String>,
    ) -> Result<Self, P4StorageError> {
        let parsed = Url::parse(rpc_url)
            .map_err(|e| P4StorageError::InvalidEndpoint(format!("URL Lotus RPC inválida: {e}")))?;
        if !policy.allows(&parsed, false) {
            return Err(P4StorageError::InvalidEndpoint(format!(
                "endpoint Lotus RPC rejeitado pela EndpointPolicy: {rpc_url}"
            )));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .map_err(|e| P4StorageError::Transport(e.to_string()))?;

        Ok(Self {
            rpc_url: parsed,
            bearer_token,
            http,
        })
    }
}

#[async_trait]
impl FilecoinProofVerifier for LotusFilecoinProofVerifier {
    async fn verify_deal_proof(
        &self,
        envelope: &EncryptedStorageEnvelope,
        query: &FilecoinDealQuery,
    ) -> Result<FilecoinDealProof, P4StorageError> {
        if !is_valid_filecoin_piece_cid(&query.expected_piece_cid) {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: format!(
                    "expected_piece_cid inválido (esperado CommP CIDv1 '{FILECOIN_COMMP_PREFIX}...'): '{}'",
                    query.expected_piece_cid
                ),
            });
        }

        // Prova de inclusão Merkle obrigatória antes de aceitar qualquer deal (`P2P-AC18`).
        let inclusion_proof =
            query
                .inclusion_proof
                .as_ref()
                .ok_or_else(|| P4StorageError::UnverifiedDealProof {
                    verdict: DealVerdict::Hold,
                    reason: "prova de inclusão Merkle ausente na consulta de deal Filecoin"
                        .to_string(),
                })?;
        verify_merkle_inclusion_proof(inclusion_proof, &envelope.ciphertext_blake3)?;

        let rpc_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "Filecoin.StateMarketStorageDeal",
            "params": [query.deal_id, serde_json::Value::Null]
        });

        let mut req = self
            .http
            .post(self.rpc_url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(rpc_body.to_string());
        if let Some(token) = &self.bearer_token {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }

        let resp = req
            .send()
            .await
            .map_err(|e| P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                reason: format!("falha de transporte ao consultar Lotus/Boost JSON-RPC: {e}"),
            })?;

        if !resp.status().is_success() {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                reason: format!(
                    "Lotus/Boost JSON-RPC retornou status HTTP {}",
                    resp.status().as_u16()
                ),
            });
        }

        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                reason: format!("falha ao ler resposta Lotus JSON-RPC: {e}"),
            })?;

        let rpc_resp: JsonRpcResponse<LotusMarketDeal> = serde_json::from_slice(&body_bytes)
            .map_err(|e| P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: format!("resposta JSON-RPC Filecoin malformada: {e}"),
            })?;

        if let Some(err) = rpc_resp.error {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                reason: format!("erro JSON-RPC Filecoin ({}): {}", err.code, err.message),
            });
        }

        let deal = rpc_resp
            .result
            .ok_or_else(|| P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                reason: format!("deal {} não encontrado no estado do mercado", query.deal_id),
            })?;

        let onchain_piece_cid = &deal.proposal.piece_cid.slash;
        if !is_valid_filecoin_piece_cid(onchain_piece_cid)
            || onchain_piece_cid != &query.expected_piece_cid
        {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: format!(
                    "PieceCID divergente (esperado {}, on-chain {})",
                    query.expected_piece_cid, onchain_piece_cid
                ),
            });
        }

        if deal.proposal.piece_size < 128 || !deal.proposal.piece_size.is_power_of_two() {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: format!("PieceSize inválido: {}", deal.proposal.piece_size),
            });
        }
        if let Some(expected_size) = query.expected_piece_size {
            if deal.proposal.piece_size != expected_size {
                return Err(P4StorageError::UnverifiedDealProof {
                    verdict: DealVerdict::Reject,
                    reason: format!(
                        "PieceSize divergente (esperado {expected_size}, on-chain {})",
                        deal.proposal.piece_size
                    ),
                });
            }
        }
        if deal.proposal.provider.trim().is_empty() {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: "Provider ausente na proposta do deal Filecoin".to_string(),
            });
        }
        if let Some(expected_provider) = &query.expected_provider {
            if &deal.proposal.provider != expected_provider {
                return Err(P4StorageError::UnverifiedDealProof {
                    verdict: DealVerdict::Reject,
                    reason: format!(
                        "Provider divergente (esperado {expected_provider}, on-chain {})",
                        deal.proposal.provider
                    ),
                });
            }
        }
        if deal.state.slash_epoch >= 0 {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Reject,
                reason: format!(
                    "deal {} punido (SlashEpoch={})",
                    query.deal_id, deal.state.slash_epoch
                ),
            });
        }
        if deal.state.sector_start_epoch <= 0 {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                reason: format!(
                    "deal {} ainda não selado em setor ativo (SectorStartEpoch={})",
                    query.deal_id, deal.state.sector_start_epoch
                ),
            });
        }
        if let Some(current_epoch) = query.current_epoch {
            if current_epoch > deal.proposal.end_epoch {
                return Err(P4StorageError::UnverifiedDealProof {
                    verdict: DealVerdict::Reject,
                    reason: format!(
                        "deal {} expirado (current_epoch={current_epoch} > EndEpoch={})",
                        query.deal_id, deal.proposal.end_epoch
                    ),
                });
            }
        }

        Ok(FilecoinDealProof {
            deal_id: query.deal_id,
            piece_cid: deal.proposal.piece_cid.slash,
            piece_size: deal.proposal.piece_size,
            provider: deal.proposal.provider,
            client: deal.proposal.client,
            verified_deal: deal.proposal.verified_deal,
            sector_start_epoch: deal.state.sector_start_epoch,
            end_epoch: deal.proposal.end_epoch,
            slash_epoch: deal.state.slash_epoch,
            inclusion_root: inclusion_proof.inclusion_root.clone(),
            verdict: DealVerdict::Verified,
        })
    }
}

// ---------------------------------------------------------------------------
// Orquestrador ponta a ponta P4 (AEAD + IPFS Kubo + Filecoin Verifier)
// ---------------------------------------------------------------------------

/// Orquestrador ponta a ponta do plano P4 que impõe cifragem AEAD client-side antes de
/// qualquer escrita em IPFS Kubo e exige prova verificável antes de anexar deals Filecoin.
pub struct P4EncryptedStorageClient<I, F> {
    ipfs: I,
    filecoin: F,
}

impl<I: IpfsPinningClient, F: FilecoinProofVerifier> P4EncryptedStorageClient<I, F> {
    pub fn new(ipfs: I, filecoin: F) -> Self {
        Self { ipfs, filecoin }
    }

    /// Cifra `plaintext` com `XChaCha20-Poly1305` no cliente, envia e fixa o ciphertext no
    /// IPFS Kubo e devolve o `EncryptedStorageEnvelope` com `cid` e `PinStatus::Pinned`.
    pub async fn encrypt_and_store(
        &self,
        key: &[u8; XCHACHA20_KEY_BYTES],
        plaintext: &[u8],
    ) -> Result<EncryptedStorageEnvelope, P4StorageError> {
        let (mut envelope, ciphertext) = seal_encrypted_payload(key, plaintext)?;
        let receipt = self
            .ipfs
            .add_and_pin_encrypted(&envelope, &ciphertext)
            .await?;
        envelope.cid = receipt.cid;
        envelope.pin_status = receipt.pin_status;
        Ok(envelope)
    }

    /// Baixa o ciphertext do IPFS Kubo, valida `ciphertext_blake3`, decifra via
    /// `XChaCha20-Poly1305` e valida `plaintext_blake3` em modo *fail-closed*.
    pub async fn fetch_and_decrypt(
        &self,
        key: &[u8; XCHACHA20_KEY_BYTES],
        envelope: &EncryptedStorageEnvelope,
    ) -> Result<Vec<u8>, P4StorageError> {
        let ciphertext = self.ipfs.fetch_verified_ciphertext(envelope).await?;
        open_encrypted_payload(key, envelope, &ciphertext)
    }

    /// Verifica e anexa uma prova de deal Filecoin verificada ao envelope.
    pub async fn verify_and_attach_deal_proof(
        &self,
        envelope: &mut EncryptedStorageEnvelope,
        query: &FilecoinDealQuery,
    ) -> Result<FilecoinDealProof, P4StorageError> {
        let proof = self.filecoin.verify_deal_proof(envelope, query).await?;
        envelope.filecoin_deal_proof = Some(proof.clone());
        Ok(proof)
    }
}

// ---------------------------------------------------------------------------
// Enquadramento binário canônico de chunks P4 para persistência no `omninode`
// ---------------------------------------------------------------------------

const MAX_ENVELOPE_JSON_BYTES: usize = 64 * 1024;

/// Valida *fail-closed* `(envelope, ciphertext)` e serializa no formato binário canônico P4:
/// `P4_CHUNK_FRAME_MAGIC (8B) || envelope_json_len (u32 BE) || envelope_json || ciphertext`.
pub fn encode_encrypted_chunk_frame(
    envelope: &EncryptedStorageEnvelope,
    ciphertext: &[u8],
) -> Result<Vec<u8>, P4StorageError> {
    validate_encrypted_upload_envelope(envelope, ciphertext)?;
    let env_json = serde_json::to_vec(envelope).map_err(|e| {
        P4StorageError::InvalidEnvelope(format!("falha ao serializar envelope: {e}"))
    })?;
    if env_json.is_empty() || env_json.len() > MAX_ENVELOPE_JSON_BYTES {
        return Err(P4StorageError::InvalidEnvelope(
            "tamanho do envelope JSON excede limite canônico".to_string(),
        ));
    }
    let env_len = u32::try_from(env_json.len())
        .map_err(|_| P4StorageError::InvalidEnvelope("envelope JSON excede u32".to_string()))?;
    let mut out =
        Vec::with_capacity(P4_CHUNK_FRAME_MAGIC.len() + 4 + env_json.len() + ciphertext.len());
    out.extend_from_slice(P4_CHUNK_FRAME_MAGIC);
    out.extend_from_slice(&env_len.to_be_bytes());
    out.extend_from_slice(&env_json);
    out.extend_from_slice(ciphertext);
    Ok(out)
}

/// Decodifica um chunk binário P4 canônico e revalida *fail-closed* o envelope AEAD e o digest
/// `BLAKE3-256` do ciphertext (`I-07`, `I-08`).
pub fn decode_encrypted_chunk_frame(
    bytes: &[u8],
) -> Result<(EncryptedStorageEnvelope, Vec<u8>), P4StorageError> {
    if bytes.len() < P4_CHUNK_FRAME_MAGIC.len() + 4 || !bytes.starts_with(P4_CHUNK_FRAME_MAGIC) {
        return Err(P4StorageError::PlaintextUploadForbidden {
            reason:
                "chunk sem enquadramento AEAD P4 canônico (ARKP4V1); persistência em claro bloqueada"
                    .to_string(),
        });
    }
    let len_start = P4_CHUNK_FRAME_MAGIC.len();
    let len_bytes: [u8; 4] = bytes[len_start..len_start + 4].try_into().map_err(|_| {
        P4StorageError::InvalidEnvelope("cabeçalho de comprimento truncado".to_string())
    })?;
    let env_len = u32::from_be_bytes(len_bytes) as usize;
    if env_len == 0 || env_len > MAX_ENVELOPE_JSON_BYTES {
        return Err(P4StorageError::InvalidEnvelope(
            "comprimento do envelope JSON inválido no frame P4".to_string(),
        ));
    }
    let env_start = len_start + 4;
    let ct_start = env_start
        .checked_add(env_len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| {
            P4StorageError::InvalidEnvelope(
                "frame P4 truncado antes do fim do envelope".to_string(),
            )
        })?;
    let envelope: EncryptedStorageEnvelope = serde_json::from_slice(&bytes[env_start..ct_start])
        .map_err(|e| {
            P4StorageError::InvalidEnvelope(format!("envelope JSON P4 malformado: {e}"))
        })?;
    let ciphertext = bytes[ct_start..].to_vec();
    validate_encrypted_upload_envelope(&envelope, &ciphertext)?;
    Ok((envelope, ciphertext))
}

// ---------------------------------------------------------------------------
// Flag fail-closed explícita para adaptador Filecoin Fase 4B (Lotus / Boost)
// ---------------------------------------------------------------------------

/// Configuração explícita da Fase 4B (adaptador Filecoin Lotus/Boost JSON-RPC).
///
/// Por invariante *fail-closed* (`P2P-AC18`), `enabled` é `false` por padrão: qualquer tentativa
/// de verificar deals Filecoin sem ativação explícita e endpoint validado retorna
/// `P4StorageError::UnverifiedDealProof { verdict: DealVerdict::Hold, .. }`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilecoinPhase4bConfig {
    pub enabled: bool,
    pub rpc_url: Option<String>,
    pub bearer_token: Option<String>,
}

impl FilecoinPhase4bConfig {
    /// Configuração padrão *fail-closed* (Fase 4B desabilitada).
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Carrega a configuração da Fase 4B a partir de variáveis de ambiente (`fail-closed` por padrão).
    pub fn from_env() -> Result<Self, P4StorageError> {
        let enabled = match std::env::var(FILECOIN_PHASE4B_ENABLED_ENV) {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "false" | "0" => false,
                "true" | "1" => true,
                other => {
                    return Err(P4StorageError::InvalidEndpoint(format!(
                        "{FILECOIN_PHASE4B_ENABLED_ENV} inválido ('{other}'): use true/false ou 1/0"
                    )));
                }
            },
            Err(std::env::VarError::NotPresent) => false,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(P4StorageError::InvalidEndpoint(format!(
                    "{FILECOIN_PHASE4B_ENABLED_ENV} contém bytes UTF-8 inválidos"
                )));
            }
        };
        let rpc_url = std::env::var(FILECOIN_PHASE4B_RPC_URL_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let bearer_token = std::env::var(FILECOIN_PHASE4B_TOKEN_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Ok(Self {
            enabled,
            rpc_url,
            bearer_token,
        })
    }
}

/// Verificador Filecoin Fase 4B protegido por flag *fail-closed* explícita (`P2P-AC18`).
///
/// Quando a flag `FilecoinPhase4bConfig::enabled` está desligada (`false`), toda consulta falha
/// fechado com `DealVerdict::Hold`. Quando habilitada, delega ao [`LotusFilecoinProofVerifier`].
#[derive(Clone, Debug)]
pub struct GatedFilecoinProofVerifier {
    inner: Option<LotusFilecoinProofVerifier>,
}

impl GatedFilecoinProofVerifier {
    /// Constrói o verificador Filecoin Fase 4B respeitando a flag *fail-closed*.
    pub fn from_config(
        config: &FilecoinPhase4bConfig,
        policy: EndpointPolicy,
    ) -> Result<Self, P4StorageError> {
        if !config.enabled {
            return Ok(Self { inner: None });
        }
        let rpc_url = config.rpc_url.as_deref().ok_or_else(|| {
            P4StorageError::InvalidEndpoint(format!(
                "{FILECOIN_PHASE4B_ENABLED_ENV}=true exige {FILECOIN_PHASE4B_RPC_URL_ENV} configurado"
            ))
        })?;
        let verifier =
            LotusFilecoinProofVerifier::new(rpc_url, policy, config.bearer_token.clone())?;
        Ok(Self {
            inner: Some(verifier),
        })
    }

    /// Retorna `true` somente quando o adaptador Lotus/Boost Fase 4B está explicitamente habilitado.
    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }
}

#[async_trait]
impl FilecoinProofVerifier for GatedFilecoinProofVerifier {
    async fn verify_deal_proof(
        &self,
        envelope: &EncryptedStorageEnvelope,
        query: &FilecoinDealQuery,
    ) -> Result<FilecoinDealProof, P4StorageError> {
        let Some(ref verifier) = self.inner else {
            return Err(P4StorageError::UnverifiedDealProof {
                verdict: DealVerdict::Hold,
                reason: format!(
                    "FAIL_CLOSED: adaptador Filecoin Fase 4B (Lotus/Boost) desabilitado por padrão (defina {FILECOIN_PHASE4B_ENABLED_ENV}=true e {FILECOIN_PHASE4B_RPC_URL_ENV})"
                ),
            });
        };
        verifier.verify_deal_proof(envelope, query).await
    }
}
