//! Bounded raw-blob acquisition, offline Bao verification, and P4 encrypted distributed storage
//! (client-side XChaCha20-Poly1305 AEAD, IPFS Kubo pinning, and Filecoin deal proof verification).
//! E02 frozen manifest profiles remain untouched.
pub mod discovery;
pub mod hashtree;
pub mod ipfs;
pub mod p4_aead;
pub mod p4_storage;
pub mod transport;
pub mod verify;

use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration or locator")]
    InvalidInput,
    #[error("byte limit exceeded")]
    TooLarge,
    #[error("SHA-256 mismatch")]
    Sha256Mismatch,
    #[error("BLAKE3 mismatch")]
    Blake3Mismatch,
    #[error("ciphertext BLAKE3 mismatch")]
    CiphertextBlake3Mismatch,
    #[error("plaintext BLAKE3 mismatch")]
    PlaintextBlake3Mismatch,
    #[error("AEAD encryption failed")]
    AeadEncryptionFailed,
    #[error("AEAD authentication failed")]
    AeadAuthenticationFailed,
    #[error("IPFS Kubo pinning failed: {0}")]
    IpfsPinningFailed(String),
    #[error("FAIL_CLOSED: Filecoin verifier not configured (Phase 4B Lotus/Boost pending)")]
    FilecoinVerifierNotConfigured,
    #[error("FAIL_CLOSED: unverified Filecoin deal {deal_id}: {reason}")]
    UnverifiedFilecoinDeal {
        deal_id: String,
        reason: &'static str,
    },
    #[error("invalid, truncated, or non-framed Bao encoding")]
    BaoInvalid,
    #[error("invalid Hashtree data: {0}")]
    HashtreeInvalid(&'static str),
    /// No configured source returned the block: an observation, not absence.
    #[error("block unavailable from configured sources")]
    BlockUnavailable([u8; 32]),
    /// The verified directory has no such entry.
    #[error("path absent from the verified tree")]
    PathAbsent,
    #[error("deadline exceeded")]
    Timeout,
    #[error("HTTP status {0}")]
    HttpStatus(u16),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP: {0}")]
    Http(#[from] reqwest::Error),
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_bytes: usize,
    pub deadline: Duration,
}

impl Limits {
    pub fn validate(self) -> Result<Self, Error> {
        if self.max_bytes == 0 || self.max_bytes > 16 * 1024 * 1024 || self.deadline.is_zero() {
            return Err(Error::InvalidInput);
        }
        Ok(self)
    }
}

/// Only explicitly configured loopback test endpoints may use cleartext.
#[derive(Clone, Copy, Debug, Default)]
pub struct EndpointPolicy {
    pub allow_cleartext_loopback: bool,
}

impl EndpointPolicy {
    pub fn allows(self, url: &url::Url, websocket: bool) -> bool {
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
        if host_lower.is_empty() || arkhe_core::egress::is_metadata_hostname(&host_lower) {
            return false;
        }
        if !self.allow_cleartext_loopback
            && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
        {
            return false;
        }
        let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
        let parsed_ip = ip_candidate.parse::<std::net::IpAddr>().ok();
        if let Some(ip) = parsed_ip {
            if arkhe_core::egress::validate_outbound_ip(ip, self.allow_cleartext_loopback).is_err()
            {
                return false;
            }
        }
        let secure = if websocket { "wss" } else { "https" };
        let clear = if websocket { "ws" } else { "http" };
        url.scheme() == secure
            || (self.allow_cleartext_loopback
                && url.scheme() == clear
                && parsed_ip.is_some_and(arkhe_core::egress::is_loopback_ip))
    }
}

/// Prefixo mágico canônico de enquadramento binário para chunks P4 cifrados armazenados
/// no `ChunkStore` do OmniNode (`XChaCha20-Poly1305` + `BLAKE3-256`, compatível com `omninode-client-js`).
pub const P4_ENCRYPTED_CHUNK_MAGIC: &[u8; 8] = b"ARKP4CHK";

/// Limite máximo de metadados JSON do envelope P4 em bytes (64 KiB) para proteção contra DoS.
pub const MAX_P4_ENVELOPE_JSON_BYTES: usize = 64 * 1024;

/// Contrato único do plano P4 para cifragem AEAD *client-side*, validação de envelope
/// e verificação de integridade por digest `BLAKE3-256` em armazenamento de chunks.
///
/// Utiliza exclusivamente `XChaCha20-Poly1305` + `BLAKE3-256` (`p4_storage`), garantindo
/// paridade bit-a-bit com `p2p/packages/omninode-client-js/src/p4-storage.ts`.
pub trait EncryptedChunkCodec: Send + Sync {
    /// Cifra `plaintext` com `XChaCha20-Poly1305` e nonce CSPRNG de 192 bits,
    /// retornando o envelope P4 e o ciphertext autenticado.
    fn seal_chunk(
        &self,
        key: &[u8; p4_storage::XCHACHA20_KEY_BYTES],
        plaintext: &[u8],
    ) -> Result<(p4_storage::EncryptedStorageEnvelope, Vec<u8>), p4_storage::P4StorageError>;

    /// Variante determinística com nonce explícito de 24 bytes (para vetores de teste
    /// e paridade Rust/TypeScript com `omninode-client-js`).
    fn seal_chunk_with_nonce(
        &self,
        key: &[u8; p4_storage::XCHACHA20_KEY_BYTES],
        nonce: &[u8; p4_storage::XCHACHA20_NONCE_BYTES],
        plaintext: &[u8],
    ) -> Result<(p4_storage::EncryptedStorageEnvelope, Vec<u8>), p4_storage::P4StorageError>;

    /// Valida *fail-closed* o envelope, o digest `BLAKE3-256` do ciphertext, a tag AEAD
    /// `XChaCha20-Poly1305` e o digest `BLAKE3-256` do plaintext decifrado.
    fn open_chunk(
        &self,
        key: &[u8; p4_storage::XCHACHA20_KEY_BYTES],
        envelope: &p4_storage::EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, p4_storage::P4StorageError>;

    /// Valida *fail-closed* que o envelope e o ciphertext cumprem `I-07` e `I-08`
    /// (algoritmo obrigatório, nonce válido, ausência de plaintext e digest `BLAKE3-256`).
    fn validate_encrypted_chunk(
        &self,
        envelope: &p4_storage::EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<(), p4_storage::P4StorageError>;

    /// Valida e serializa `(envelope, ciphertext)` no enquadramento binário canônico
    /// `ARKP4CHK` para persistência em `ChunkStore`.
    fn encode_encrypted_chunk(
        &self,
        envelope: &p4_storage::EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, p4_storage::P4StorageError>;

    /// Decodifica e valida *fail-closed* um blob persistido em `ChunkStore`, rejeitando
    /// texto claro, cabeçalho ausente, envelope malformado, bytes extras ou digest adulterado.
    fn decode_and_validate_chunk(
        &self,
        stored_bytes: &[u8],
    ) -> Result<(p4_storage::EncryptedStorageEnvelope, Vec<u8>), p4_storage::P4StorageError>;
}

/// Implementação canônica única de [`EncryptedChunkCodec`] baseada em `XChaCha20-Poly1305`
/// e `BLAKE3-256` (`crate::p4_storage`), compatível com `omninode-client-js`.
#[derive(Clone, Copy, Debug, Default)]
pub struct XChaCha20Poly1305ChunkCodec;

fn read_chunk_slice<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    len: usize,
) -> Result<&'a [u8], p4_storage::P4StorageError> {
    let end = pos.checked_add(len).ok_or_else(|| {
        p4_storage::P4StorageError::InvalidEnvelope("overflow no offset wire".into())
    })?;
    let slice = bytes.get(*pos..end).ok_or_else(|| {
        p4_storage::P4StorageError::InvalidEnvelope("chunk cifrado P4 truncado".into())
    })?;
    *pos = end;
    Ok(slice)
}

fn read_chunk_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, p4_storage::P4StorageError> {
    let raw: [u8; 4] = read_chunk_slice(bytes, pos, 4)?
        .try_into()
        .map_err(|_| p4_storage::P4StorageError::InvalidEnvelope("campo u32 truncado".into()))?;
    Ok(u32::from_be_bytes(raw))
}

impl EncryptedChunkCodec for XChaCha20Poly1305ChunkCodec {
    fn seal_chunk(
        &self,
        key: &[u8; p4_storage::XCHACHA20_KEY_BYTES],
        plaintext: &[u8],
    ) -> Result<(p4_storage::EncryptedStorageEnvelope, Vec<u8>), p4_storage::P4StorageError> {
        p4_storage::seal_encrypted_payload(key, plaintext)
    }

    fn seal_chunk_with_nonce(
        &self,
        key: &[u8; p4_storage::XCHACHA20_KEY_BYTES],
        nonce: &[u8; p4_storage::XCHACHA20_NONCE_BYTES],
        plaintext: &[u8],
    ) -> Result<(p4_storage::EncryptedStorageEnvelope, Vec<u8>), p4_storage::P4StorageError> {
        p4_storage::seal_encrypted_payload_with_nonce(key, nonce, plaintext)
    }

    fn open_chunk(
        &self,
        key: &[u8; p4_storage::XCHACHA20_KEY_BYTES],
        envelope: &p4_storage::EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, p4_storage::P4StorageError> {
        p4_storage::open_encrypted_payload(key, envelope, ciphertext)
    }

    fn validate_encrypted_chunk(
        &self,
        envelope: &p4_storage::EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<(), p4_storage::P4StorageError> {
        p4_storage::validate_encrypted_upload_envelope(envelope, ciphertext)
    }

    fn encode_encrypted_chunk(
        &self,
        envelope: &p4_storage::EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, p4_storage::P4StorageError> {
        self.validate_encrypted_chunk(envelope, ciphertext)?;
        if ciphertext.len() > p4_storage::DEFAULT_MAX_STORAGE_BYTES {
            return Err(p4_storage::P4StorageError::PayloadTooLarge {
                max_bytes: p4_storage::DEFAULT_MAX_STORAGE_BYTES,
            });
        }

        let env_json = serde_json::to_vec(envelope).map_err(|e| {
            p4_storage::P4StorageError::InvalidEnvelope(format!(
                "falha ao serializar envelope P4: {e}"
            ))
        })?;
        if env_json.len() > MAX_P4_ENVELOPE_JSON_BYTES {
            return Err(p4_storage::P4StorageError::InvalidEnvelope(
                "metadados do envelope P4 excedem o limite máximo de 64 KiB".into(),
            ));
        }

        let env_len = u32::try_from(env_json.len()).map_err(|_| {
            p4_storage::P4StorageError::InvalidEnvelope("comprimento de envelope excede u32".into())
        })?;
        let ct_len = u32::try_from(ciphertext.len()).map_err(|_| {
            p4_storage::P4StorageError::InvalidEnvelope(
                "comprimento de ciphertext excede u32".into(),
            )
        })?;

        let mut out = Vec::with_capacity(
            P4_ENCRYPTED_CHUNK_MAGIC.len() + 1 + 4 + env_json.len() + 4 + ciphertext.len(),
        );
        out.extend_from_slice(P4_ENCRYPTED_CHUNK_MAGIC);
        out.push(p4_storage::ENVELOPE_VERSION);
        out.extend_from_slice(&env_len.to_be_bytes());
        out.extend_from_slice(&env_json);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(ciphertext);
        Ok(out)
    }

    fn decode_and_validate_chunk(
        &self,
        stored_bytes: &[u8],
    ) -> Result<(p4_storage::EncryptedStorageEnvelope, Vec<u8>), p4_storage::P4StorageError> {
        if !stored_bytes.starts_with(P4_ENCRYPTED_CHUNK_MAGIC) {
            return Err(p4_storage::P4StorageError::PlaintextUploadForbidden {
                reason: "payload sem cabeçalho mágico de chunk AEAD P4 (texto claro rejeitado)"
                    .to_string(),
            });
        }

        let mut pos = P4_ENCRYPTED_CHUNK_MAGIC.len();
        let version = read_chunk_slice(stored_bytes, &mut pos, 1)?[0];
        if version != p4_storage::ENVELOPE_VERSION {
            return Err(p4_storage::P4StorageError::InvalidEnvelope(format!(
                "versão wire de chunk P4 não suportada: {version} (esperada {})",
                p4_storage::ENVELOPE_VERSION
            )));
        }

        let env_len = read_chunk_u32(stored_bytes, &mut pos)? as usize;
        if env_len == 0 || env_len > MAX_P4_ENVELOPE_JSON_BYTES {
            return Err(p4_storage::P4StorageError::InvalidEnvelope(
                "comprimento de envelope P4 inválido".into(),
            ));
        }
        let env_bytes = read_chunk_slice(stored_bytes, &mut pos, env_len)?;
        let envelope: p4_storage::EncryptedStorageEnvelope = serde_json::from_slice(env_bytes)
            .map_err(|e| {
                p4_storage::P4StorageError::InvalidEnvelope(format!(
                    "envelope P4 malformado no armazenamento: {e}"
                ))
            })?;

        let ct_len = read_chunk_u32(stored_bytes, &mut pos)? as usize;
        if ct_len > p4_storage::DEFAULT_MAX_STORAGE_BYTES {
            return Err(p4_storage::P4StorageError::PayloadTooLarge {
                max_bytes: p4_storage::DEFAULT_MAX_STORAGE_BYTES,
            });
        }
        let ciphertext = read_chunk_slice(stored_bytes, &mut pos, ct_len)?.to_vec();

        if pos != stored_bytes.len() {
            return Err(p4_storage::P4StorageError::InvalidEnvelope(
                "bytes extras não autenticados ao final do chunk cifrado P4".into(),
            ));
        }

        self.validate_encrypted_chunk(&envelope, &ciphertext)?;
        Ok((envelope, ciphertext))
    }
}

#[cfg(test)]
mod encrypted_chunk_codec_tests {
    use super::*;

    #[test]
    fn xchacha20_codec_round_trip_and_rejects_plaintext_and_tampering() {
        let codec = XChaCha20Poly1305ChunkCodec;
        let key = [0x5Au8; p4_storage::XCHACHA20_KEY_BYTES];
        let nonce = [0x11u8; p4_storage::XCHACHA20_NONCE_BYTES];
        let plaintext = b"chunk-p4-canonico-omninode";

        let (envelope, ciphertext) = codec
            .seal_chunk_with_nonce(&key, &nonce, plaintext)
            .expect("selagem AEAD XChaCha20-Poly1305 deve suceder");
        assert_eq!(envelope.aead_alg, p4_storage::AEAD_ALG_XCHACHA20_POLY1305);

        let encoded = codec
            .encode_encrypted_chunk(&envelope, &ciphertext)
            .expect("codificação wire ARKP4CHK deve suceder");
        let (decoded_env, decoded_ct) = codec
            .decode_and_validate_chunk(&encoded)
            .expect("decodificação e validação de integridade devem suceder");
        assert_eq!(decoded_env, envelope);
        assert_eq!(decoded_ct, ciphertext);

        let opened = codec
            .open_chunk(&key, &decoded_env, &decoded_ct)
            .expect("decifragem AEAD deve recuperar plaintext exato");
        assert_eq!(opened, plaintext);

        // Texto claro sem cabeçalho mágico deve ser rejeitado fail-closed.
        let err_plain = codec
            .decode_and_validate_chunk(plaintext)
            .expect_err("texto claro deve ser rejeitado");
        assert!(matches!(
            err_plain,
            p4_storage::P4StorageError::PlaintextUploadForbidden { .. }
        ));

        // Corrupção de 1 bit no ciphertext deve falhar na verificação BLAKE3.
        let mut tampered = encoded.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let err_tampered = codec
            .decode_and_validate_chunk(&tampered)
            .expect_err("ciphertext corrompido deve ser rejeitado");
        assert!(matches!(
            err_tampered,
            p4_storage::P4StorageError::DigestMismatch { .. }
        ));

        // Bytes extras ao final devem ser rejeitados.
        let mut trailing = encoded;
        trailing.push(0xFF);
        let err_trailing = codec
            .decode_and_validate_chunk(&trailing)
            .expect_err("bytes extras devem ser rejeitados");
        assert!(matches!(
            err_trailing,
            p4_storage::P4StorageError::InvalidEnvelope(_)
        ));
    }
}
