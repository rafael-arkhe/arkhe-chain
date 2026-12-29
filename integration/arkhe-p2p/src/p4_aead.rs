//! Contrato fail-closed de cifragem AEAD *client-side* para Armazenamento Distribuído P4
//! (Invariante `I-07` / `P2P-AC16`).
//!
//! Nenhum payload em claro nem material de chave em claro pode atravessar a fronteira de
//! upload para gateways IPFS/Filecoin. Toda carga útil precisa ser selada no cliente com
//! `AES-256-GCM`, chave derivada por objeto/sessão via `HKDF-SHA256`, nonce único de 96 bits,
//! AAD canônico vinculando `content_id` e `object_scope`, e verificação de integridade
//! `BLAKE3` na leitura/decifragem.

use crate::hashtree::HashtreeCid;
use aes_gcm::{
    aead::{rand_core::RngCore, Aead, OsRng, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Mutex;

/// Prefixo mágico de enquadramento wire do envelope AEAD P4.
pub const P4_AEAD_ENVELOPE_MAGIC: &[u8; 9] = b"ARKP4AEAD";

/// Versão canônica do formato de envelope AEAD P4.
pub const P4_AEAD_ENVELOPE_VERSION: u8 = 1;

/// Tamanho do nonce de 96 bits para `AES-256-GCM`.
pub const AES_256_GCM_NONCE_LEN: usize = 12;

/// Tamanho mínimo da tag de autenticação `AES-256-GCM` (128 bits).
pub const AES_256_GCM_TAG_LEN: usize = 16;

/// Limite superior de tamanho de payload suportado pela fronteira P4 (16 MiB).
pub const MAX_P4_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

const MAX_LABEL_BYTES: usize = 1024;
const HKDF_SALT_PREFIX: &[u8] = b"arkhe-p4-aead-hkdf-salt-v1|";
const HKDF_INFO_PREFIX: &[u8] = b"arkhe-p4-aead-aes256gcm-key-v1|";

const FORBIDDEN_METADATA_KEY_SEGMENTS: &[&str] = &[
    "key",
    "keys",
    "secret",
    "secrets",
    "private",
    "privkey",
    "passphrase",
    "password",
    "seed",
    "mnemonic",
    "chk",
    "cek",
    "dek",
    "kek",
    "decrypt",
    "decryption",
];

const FORBIDDEN_VALUE_MARKERS: &[&str] = &[
    "begin private key",
    "begin encrypted private key",
    "begin openssh private key",
    "decrypt_key=",
    "encryption_key=",
    "aead_key=",
    "private_key=",
    "chk_key=",
];

/// Suíte criptográfica AEAD suportada na fronteira P4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum P4CipherSuite {
    /// `AES-256-GCM` com derivação de chave por objeto/sessão via `HKDF-SHA256`.
    Aes256Gcm = 1,
}

impl P4CipherSuite {
    fn from_byte(byte: u8) -> Result<Self, P4AeadError> {
        match byte {
            1 => Ok(Self::Aes256Gcm),
            _ => Err(P4AeadError::InvalidEnvelope("suíte AEAD não suportada")),
        }
    }
}

/// Erros fail-closed da fronteira de cifragem AEAD *client-side* P4 (`I-07` / `P2P-AC16`).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum P4AeadError {
    #[error("FAIL_CLOSED: envio de payload em claro bloqueado na fronteira P4 (I-07 / P2P-AC16)")]
    PlaintextUploadForbidden,

    #[error("FAIL_CLOSED: material de chave em claro bloqueado nos metadados do gateway P4: {0}")]
    CleartextKeyMaterialForbidden(String),

    #[error("FAIL_CLOSED: entrada inválida para envelope AEAD P4: {0}")]
    InvalidInput(&'static str),

    #[error("FAIL_CLOSED: envelope AEAD P4 inválido ou malformado: {0}")]
    InvalidEnvelope(&'static str),

    #[error("FAIL_CLOSED: reutilização de nonce detectada para o mesmo escopo/objeto P4")]
    NonceReuseDetected,

    #[error("FAIL_CLOSED: falha na derivação de chave HKDF-SHA256 por objeto P4")]
    KeyDerivationFailed,

    #[error("FAIL_CLOSED: falha na cifragem AEAD client-side P4")]
    AeadEncryptionFailed,

    #[error("FAIL_CLOSED: falha na autenticação AEAD (ciphertext, tag ou AAD divergente)")]
    AeadAuthenticationFailed,

    #[error("FAIL_CLOSED: divergência de integridade BLAKE3: {0}")]
    Blake3IntegrityMismatch(&'static str),

    #[error("FAIL_CLOSED: erro no backend de armazenamento P4: {0}")]
    StorageBackend(String),
}

/// Material de chave mestre/sessão mantido exclusivamente no cliente (nunca enviado ao gateway).
#[derive(Clone, PartialEq, Eq)]
pub struct P4ClientKeyMaterial {
    bytes: [u8; 32],
}

impl fmt::Debug for P4ClientKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("P4ClientKeyMaterial([REDACTED])")
    }
}

impl Drop for P4ClientKeyMaterial {
    fn drop(&mut self) {
        self.bytes.fill(0);
        let _ = std::hint::black_box(&self.bytes);
    }
}

impl P4ClientKeyMaterial {
    /// Constrói o material de chave do cliente rejeitando chave nula (`[0u8; 32]`).
    pub fn new(bytes: [u8; 32]) -> Result<Self, P4AeadError> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(P4AeadError::InvalidInput(
                "material de chave não pode ser nulo",
            ));
        }
        Ok(Self { bytes })
    }

    /// Retorna os bytes brutos da chave apenas no escopo interno do crate.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

struct DerivedObjectKey([u8; 32]);

impl Drop for DerivedObjectKey {
    fn drop(&mut self) {
        self.0.fill(0);
        let _ = std::hint::black_box(&self.0);
    }
}

/// Envelope AEAD autenticado produzido no cliente antes de qualquer envio P4.
///
/// Todos os campos são privados para impedir forjamento externo por *struct literal*.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSideAeadEnvelope {
    version: u8,
    cipher_suite: P4CipherSuite,
    content_id: String,
    object_scope: String,
    nonce: [u8; AES_256_GCM_NONCE_LEN],
    ciphertext: Vec<u8>,
    ciphertext_blake3: [u8; 32],
    plaintext_blake3: [u8; 32],
}

impl ClientSideAeadEnvelope {
    /// Cifra `plaintext` no cliente com nonce aleatório único (CSPRNG), chave derivada por
    /// objeto/sessão (`HKDF-SHA256`) e AAD vinculando `content_id` e `object_scope`.
    pub fn seal(
        key: &P4ClientKeyMaterial,
        content_id: &str,
        object_scope: &str,
        plaintext: &[u8],
    ) -> Result<Self, P4AeadError> {
        let nonce = generate_unique_nonce()?;
        Self::seal_with_nonce(key, content_id, object_scope, nonce, plaintext)
    }

    /// Variante explícita de [`Self::seal`] com nonce fornecido pelo chamador (rejeita nonce nulo).
    pub fn seal_with_nonce(
        key: &P4ClientKeyMaterial,
        content_id: &str,
        object_scope: &str,
        nonce: [u8; AES_256_GCM_NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<Self, P4AeadError> {
        validate_label(content_id, "content_id inválido")?;
        validate_label(object_scope, "object_scope inválido")?;
        validate_nonce(&nonce)?;
        if plaintext.len() > MAX_P4_PAYLOAD_BYTES {
            return Err(P4AeadError::InvalidInput("payload excede limite máximo P4"));
        }

        let derived = derive_object_key(key, content_id, object_scope, &nonce)?;
        let aad = build_canonical_aad(
            P4_AEAD_ENVELOPE_VERSION,
            P4CipherSuite::Aes256Gcm,
            content_id,
            object_scope,
            &nonce,
        );
        let cipher =
            Aes256Gcm::new_from_slice(&derived.0).map_err(|_| P4AeadError::AeadEncryptionFailed)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| P4AeadError::AeadEncryptionFailed)?;

        let ciphertext_blake3 = *blake3::hash(&ciphertext).as_bytes();
        let plaintext_blake3 = *blake3::hash(plaintext).as_bytes();

        Ok(Self {
            version: P4_AEAD_ENVELOPE_VERSION,
            cipher_suite: P4CipherSuite::Aes256Gcm,
            content_id: content_id.to_owned(),
            object_scope: object_scope.to_owned(),
            nonce,
            ciphertext,
            ciphertext_blake3,
            plaintext_blake3,
        })
    }

    /// Verifica integridade `BLAKE3` do ciphertext, vínculo de AAD (`content_id`/`object_scope`),
    /// autenticidade AEAD (`AES-256-GCM`) e integridade `BLAKE3` do plaintext decifrado.
    pub fn open(
        &self,
        key: &P4ClientKeyMaterial,
        expected_content_id: &str,
        expected_object_scope: &str,
        expected_plaintext_blake3: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, P4AeadError> {
        validate_label(expected_content_id, "expected_content_id inválido")?;
        validate_label(expected_object_scope, "expected_object_scope inválido")?;
        self.validate_structure()?;

        if self.content_id != expected_content_id || self.object_scope != expected_object_scope {
            return Err(P4AeadError::AeadAuthenticationFailed);
        }

        let derived =
            derive_object_key(key, expected_content_id, expected_object_scope, &self.nonce)?;
        let aad = build_canonical_aad(
            self.version,
            self.cipher_suite,
            expected_content_id,
            expected_object_scope,
            &self.nonce,
        );
        let cipher = Aes256Gcm::new_from_slice(&derived.0)
            .map_err(|_| P4AeadError::AeadAuthenticationFailed)?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| P4AeadError::AeadAuthenticationFailed)?;

        let actual_plaintext_blake3 = *blake3::hash(&plaintext).as_bytes();
        if actual_plaintext_blake3 != self.plaintext_blake3 {
            return Err(P4AeadError::Blake3IntegrityMismatch(
                "digest BLAKE3 do plaintext diverge do envelope",
            ));
        }
        if let Some(expected_b3) = expected_plaintext_blake3 {
            if actual_plaintext_blake3 != expected_b3 {
                return Err(P4AeadError::Blake3IntegrityMismatch(
                    "digest BLAKE3 do plaintext diverge do esperado pelo chamador",
                ));
            }
        }

        Ok(plaintext)
    }

    /// Serializa o envelope no formato binário canônico com cabeçalho mágico `ARKP4AEAD`.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, P4AeadError> {
        self.validate_structure()?;
        let cid_bytes = self.content_id.as_bytes();
        let scope_bytes = self.object_scope.as_bytes();
        let cid_len = u32::try_from(cid_bytes.len())
            .map_err(|_| P4AeadError::InvalidEnvelope("content_id muito longo"))?;
        let scope_len = u32::try_from(scope_bytes.len())
            .map_err(|_| P4AeadError::InvalidEnvelope("object_scope muito longo"))?;
        let ct_len = u32::try_from(self.ciphertext.len())
            .map_err(|_| P4AeadError::InvalidEnvelope("ciphertext muito longo"))?;

        let total_len = P4_AEAD_ENVELOPE_MAGIC.len()
            + 1
            + 1
            + AES_256_GCM_NONCE_LEN
            + 32
            + 32
            + 4
            + cid_bytes.len()
            + 4
            + scope_bytes.len()
            + 4
            + self.ciphertext.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(P4_AEAD_ENVELOPE_MAGIC);
        out.push(self.version);
        out.push(self.cipher_suite as u8);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext_blake3);
        out.extend_from_slice(&self.plaintext_blake3);
        out.extend_from_slice(&cid_len.to_be_bytes());
        out.extend_from_slice(cid_bytes);
        out.extend_from_slice(&scope_len.to_be_bytes());
        out.extend_from_slice(scope_bytes);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Decodifica estritamente um envelope selado a partir de bytes wire canônicos.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, P4AeadError> {
        let mut pos = 0usize;
        let magic = take_slice(bytes, &mut pos, P4_AEAD_ENVELOPE_MAGIC.len())?;
        if magic != P4_AEAD_ENVELOPE_MAGIC {
            return Err(P4AeadError::InvalidEnvelope("cabeçalho mágico ausente"));
        }
        let version = take_slice(bytes, &mut pos, 1)?[0];
        if version != P4_AEAD_ENVELOPE_VERSION {
            return Err(P4AeadError::InvalidEnvelope("versão não suportada"));
        }
        let cipher_suite = P4CipherSuite::from_byte(take_slice(bytes, &mut pos, 1)?[0])?;
        let nonce: [u8; AES_256_GCM_NONCE_LEN] =
            take_slice(bytes, &mut pos, AES_256_GCM_NONCE_LEN)?
                .try_into()
                .map_err(|_| P4AeadError::InvalidEnvelope("nonce inválido"))?;
        let ciphertext_blake3: [u8; 32] = take_slice(bytes, &mut pos, 32)?
            .try_into()
            .map_err(|_| P4AeadError::InvalidEnvelope("ciphertext_blake3 inválido"))?;
        let plaintext_blake3: [u8; 32] = take_slice(bytes, &mut pos, 32)?
            .try_into()
            .map_err(|_| P4AeadError::InvalidEnvelope("plaintext_blake3 inválido"))?;

        let cid_len = take_u32(bytes, &mut pos)? as usize;
        if cid_len == 0 || cid_len > MAX_LABEL_BYTES {
            return Err(P4AeadError::InvalidEnvelope(
                "comprimento de content_id inválido",
            ));
        }
        let content_id = std::str::from_utf8(take_slice(bytes, &mut pos, cid_len)?)
            .map_err(|_| P4AeadError::InvalidEnvelope("content_id não UTF-8"))?
            .to_owned();

        let scope_len = take_u32(bytes, &mut pos)? as usize;
        if scope_len == 0 || scope_len > MAX_LABEL_BYTES {
            return Err(P4AeadError::InvalidEnvelope(
                "comprimento de object_scope inválido",
            ));
        }
        let object_scope = std::str::from_utf8(take_slice(bytes, &mut pos, scope_len)?)
            .map_err(|_| P4AeadError::InvalidEnvelope("object_scope não UTF-8"))?
            .to_owned();

        let ct_len = take_u32(bytes, &mut pos)? as usize;
        if !(AES_256_GCM_TAG_LEN..=MAX_P4_PAYLOAD_BYTES + AES_256_GCM_TAG_LEN).contains(&ct_len) {
            return Err(P4AeadError::InvalidEnvelope(
                "comprimento de ciphertext inválido",
            ));
        }
        let ciphertext = take_slice(bytes, &mut pos, ct_len)?.to_vec();

        if pos != bytes.len() {
            return Err(P4AeadError::InvalidEnvelope(
                "bytes extras não autenticados ao final do envelope",
            ));
        }

        let envelope = Self {
            version,
            cipher_suite,
            content_id,
            object_scope,
            nonce,
            ciphertext,
            ciphertext_blake3,
            plaintext_blake3,
        };
        envelope.validate_structure()?;
        Ok(envelope)
    }

    fn validate_structure(&self) -> Result<(), P4AeadError> {
        if self.version != P4_AEAD_ENVELOPE_VERSION {
            return Err(P4AeadError::InvalidEnvelope("versão inválida"));
        }
        validate_label(&self.content_id, "content_id inválido")?;
        validate_label(&self.object_scope, "object_scope inválido")?;
        validate_nonce(&self.nonce)?;
        if !(AES_256_GCM_TAG_LEN..=MAX_P4_PAYLOAD_BYTES + AES_256_GCM_TAG_LEN)
            .contains(&self.ciphertext.len())
        {
            return Err(P4AeadError::InvalidEnvelope(
                "tamanho do ciphertext fora do intervalo válido",
            ));
        }
        if blake3::hash(&self.ciphertext).as_bytes() != &self.ciphertext_blake3 {
            return Err(P4AeadError::Blake3IntegrityMismatch(
                "digest BLAKE3 do ciphertext não confere",
            ));
        }
        Ok(())
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn cipher_suite(&self) -> P4CipherSuite {
        self.cipher_suite
    }

    pub fn content_id(&self) -> &str {
        &self.content_id
    }

    pub fn object_scope(&self) -> &str {
        &self.object_scope
    }

    pub fn nonce(&self) -> &[u8; AES_256_GCM_NONCE_LEN] {
        &self.nonce
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn ciphertext_blake3(&self) -> [u8; 32] {
        self.ciphertext_blake3
    }

    pub fn plaintext_blake3(&self) -> [u8; 32] {
        self.plaintext_blake3
    }
}

/// Objeto P4 cifrado e aprovado pelo [`AeadP4UploadGuard`], pronto para envio ao gateway.
///
/// Campos privados impedem construção direta sem passar pelas verificações fail-closed do guard.
///
/// ```compile_fail
/// use arkhe_p2p::p4_aead::EncryptedP4Object;
/// use std::collections::BTreeMap;
/// let _forged = EncryptedP4Object {
///     envelope: todo!(),
///     wire_bytes: b"plaintext".to_vec(),
///     gateway_metadata: BTreeMap::new(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedP4Object {
    envelope: ClientSideAeadEnvelope,
    wire_bytes: Vec<u8>,
    gateway_metadata: BTreeMap<String, String>,
}

impl EncryptedP4Object {
    pub fn envelope(&self) -> &ClientSideAeadEnvelope {
        &self.envelope
    }

    pub fn wire_bytes(&self) -> &[u8] {
        &self.wire_bytes
    }

    pub fn gateway_metadata(&self) -> &BTreeMap<String, String> {
        &self.gateway_metadata
    }
}

/// Carga candidata submetida à fronteira de upload P4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P4UploadPayload {
    /// Tentativa explícita de upload em claro — sempre bloqueada fail-closed.
    Plaintext(Vec<u8>),
    /// Bytes brutos submetidos ao gateway — só aceitos se decodificarem como envelope AEAD válido.
    RawWireBytes(Vec<u8>),
    /// Envelope AEAD previamente selado no cliente.
    Encrypted(ClientSideAeadEnvelope),
}

/// Recibo retornado pelo adaptador de gateway IPFS/Filecoin após persistência do objeto cifrado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P4UploadReceipt {
    pub gateway_cid: String,
    pub ciphertext_blake3: [u8; 32],
    pub bytes_stored: usize,
}

/// Fronteira abstrata de upload para Armazenamento Distribuído P4 (IPFS/Filecoin).
///
/// Só aceita [`EncryptedP4Object`] validado pelo [`AeadP4UploadGuard`].
pub trait P4StorageUploader {
    fn upload_encrypted(&self, object: &EncryptedP4Object) -> Result<P4UploadReceipt, P4AeadError>;
}

/// Guardião fail-closed que impõe `I-07` / `P2P-AC16` antes de qualquer envio ao gateway P4.
pub struct AeadP4UploadGuard<U: P4StorageUploader> {
    uploader: U,
    seen_nonces: Mutex<HashSet<(String, String, [u8; AES_256_GCM_NONCE_LEN])>>,
}

impl<U: P4StorageUploader> AeadP4UploadGuard<U> {
    /// Cria um guardião fail-closed envolvendo o adaptador `uploader`.
    pub fn new(uploader: U) -> Self {
        Self {
            uploader,
            seen_nonces: Mutex::new(HashSet::new()),
        }
    }

    /// Retorna referência somente leitura ao uploader subjacente.
    pub fn uploader(&self) -> &U {
        &self.uploader
    }

    /// Valida e encaminha uma carga candidata ao gateway P4, rejeitando fail-closed qualquer
    /// payload em claro, envelope inválido, reutilização de nonce ou chave em metadados.
    pub fn upload_payload(
        &self,
        payload: P4UploadPayload,
        gateway_metadata: BTreeMap<String, String>,
    ) -> Result<P4UploadReceipt, P4AeadError> {
        self.upload_payload_with_key_scan(payload, gateway_metadata, &[])
    }

    /// Cifra `plaintext` no cliente, valida metadados contra vazamento da chave mestre/derivada
    /// e realiza o upload autenticado ao gateway P4.
    pub fn encrypt_and_upload(
        &self,
        key: &P4ClientKeyMaterial,
        content_id: &str,
        object_scope: &str,
        plaintext: &[u8],
        gateway_metadata: BTreeMap<String, String>,
    ) -> Result<(ClientSideAeadEnvelope, P4UploadReceipt), P4AeadError> {
        let envelope = ClientSideAeadEnvelope::seal(key, content_id, object_scope, plaintext)?;
        let derived = derive_object_key(key, content_id, object_scope, envelope.nonce())?;
        let receipt = self.upload_payload_with_key_scan(
            P4UploadPayload::Encrypted(envelope.clone()),
            gateway_metadata,
            &[key.as_bytes(), &derived.0],
        )?;
        Ok((envelope, receipt))
    }

    /// Decifra e verifica integridade `BLAKE3` + autenticidade AEAD + vínculo AAD na leitura P4.
    pub fn decrypt_and_verify(
        &self,
        key: &P4ClientKeyMaterial,
        envelope: &ClientSideAeadEnvelope,
        expected_content_id: &str,
        expected_object_scope: &str,
        expected_plaintext_blake3: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, P4AeadError> {
        envelope.open(
            key,
            expected_content_id,
            expected_object_scope,
            expected_plaintext_blake3,
        )
    }

    fn upload_payload_with_key_scan(
        &self,
        payload: P4UploadPayload,
        gateway_metadata: BTreeMap<String, String>,
        forbidden_key_materials: &[&[u8; 32]],
    ) -> Result<P4UploadReceipt, P4AeadError> {
        let envelope = match payload {
            P4UploadPayload::Plaintext(_) => return Err(P4AeadError::PlaintextUploadForbidden),
            P4UploadPayload::RawWireBytes(bytes) => {
                if !bytes.starts_with(P4_AEAD_ENVELOPE_MAGIC) {
                    return Err(P4AeadError::PlaintextUploadForbidden);
                }
                ClientSideAeadEnvelope::from_wire_bytes(&bytes)?
            }
            P4UploadPayload::Encrypted(envelope) => {
                envelope.validate_structure()?;
                envelope
            }
        };

        validate_gateway_metadata(&gateway_metadata, forbidden_key_materials)?;

        let wire_bytes = envelope.to_wire_bytes()?;
        let nonce_key = (
            envelope.content_id.clone(),
            envelope.object_scope.clone(),
            envelope.nonce,
        );
        {
            let mut seen = self
                .seen_nonces
                .lock()
                .map_err(|_| P4AeadError::InvalidEnvelope("estado interno do guard corrompido"))?;
            if !seen.insert(nonce_key) {
                return Err(P4AeadError::NonceReuseDetected);
            }
        }

        let object = EncryptedP4Object {
            envelope,
            wire_bytes,
            gateway_metadata,
        };
        self.uploader.upload_encrypted(&object)
    }
}

fn generate_unique_nonce() -> Result<[u8; AES_256_GCM_NONCE_LEN], P4AeadError> {
    let mut nonce = [0u8; AES_256_GCM_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    if nonce.iter().all(|&b| b == 0) {
        OsRng.fill_bytes(&mut nonce);
    }
    validate_nonce(&nonce)?;
    Ok(nonce)
}

fn validate_nonce(nonce: &[u8; AES_256_GCM_NONCE_LEN]) -> Result<(), P4AeadError> {
    if nonce.iter().all(|&b| b == 0) {
        return Err(P4AeadError::InvalidInput("nonce não pode ser nulo"));
    }
    Ok(())
}

fn validate_label(value: &str, msg: &'static str) -> Result<(), P4AeadError> {
    if value.is_empty()
        || value.len() > MAX_LABEL_BYTES
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return Err(P4AeadError::InvalidInput(msg));
    }
    Ok(())
}

fn derive_object_key(
    key: &P4ClientKeyMaterial,
    content_id: &str,
    object_scope: &str,
    nonce: &[u8; AES_256_GCM_NONCE_LEN],
) -> Result<DerivedObjectKey, P4AeadError> {
    let mut salt = Vec::with_capacity(HKDF_SALT_PREFIX.len() + nonce.len());
    salt.extend_from_slice(HKDF_SALT_PREFIX);
    salt.extend_from_slice(nonce);

    let cid_bytes = content_id.as_bytes();
    let scope_bytes = object_scope.as_bytes();
    let mut info =
        Vec::with_capacity(HKDF_INFO_PREFIX.len() + 4 + cid_bytes.len() + 4 + scope_bytes.len());
    info.extend_from_slice(HKDF_INFO_PREFIX);
    info.extend_from_slice(&(cid_bytes.len() as u32).to_be_bytes());
    info.extend_from_slice(cid_bytes);
    info.extend_from_slice(&(scope_bytes.len() as u32).to_be_bytes());
    info.extend_from_slice(scope_bytes);

    let mut derived = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), key.as_bytes())
        .expand(&info, &mut derived)
        .map_err(|_| P4AeadError::KeyDerivationFailed)?;
    Ok(DerivedObjectKey(derived))
}

fn build_canonical_aad(
    version: u8,
    cipher_suite: P4CipherSuite,
    content_id: &str,
    object_scope: &str,
    nonce: &[u8; AES_256_GCM_NONCE_LEN],
) -> Vec<u8> {
    let cid_bytes = content_id.as_bytes();
    let scope_bytes = object_scope.as_bytes();
    let mut aad = Vec::with_capacity(
        P4_AEAD_ENVELOPE_MAGIC.len()
            + 1
            + 1
            + 4
            + cid_bytes.len()
            + 4
            + scope_bytes.len()
            + nonce.len(),
    );
    aad.extend_from_slice(P4_AEAD_ENVELOPE_MAGIC);
    aad.push(version);
    aad.push(cipher_suite as u8);
    aad.extend_from_slice(&(cid_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(cid_bytes);
    aad.extend_from_slice(&(scope_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(scope_bytes);
    aad.extend_from_slice(nonce);
    aad
}

fn take_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], P4AeadError> {
    let end = pos
        .checked_add(len)
        .ok_or(P4AeadError::InvalidEnvelope("overflow no offset wire"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or(P4AeadError::InvalidEnvelope("envelope wire truncado"))?;
    *pos = end;
    Ok(slice)
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, P4AeadError> {
    let raw: [u8; 4] = take_slice(bytes, pos, 4)?
        .try_into()
        .map_err(|_| P4AeadError::InvalidEnvelope("campo u32 truncado"))?;
    Ok(u32::from_be_bytes(raw))
}

fn validate_gateway_metadata(
    metadata: &BTreeMap<String, String>,
    forbidden_key_materials: &[&[u8; 32]],
) -> Result<(), P4AeadError> {
    for (name, value) in metadata {
        if name.is_empty()
            || name.len() > MAX_LABEL_BYTES
            || name.bytes().any(|b| b.is_ascii_control())
            || value.bytes().any(|b| b.is_ascii_control())
        {
            return Err(P4AeadError::InvalidInput(
                "cabeçalho/metadado de gateway inválido",
            ));
        }

        let normalized_name = name.to_ascii_lowercase().replace(['_', '.', ' ', '/'], "-");
        if normalized_name == "authorization"
            || normalized_name
                .split('-')
                .any(|seg| FORBIDDEN_METADATA_KEY_SEGMENTS.contains(&seg))
        {
            return Err(P4AeadError::CleartextKeyMaterialForbidden(format!(
                "nome de metadado/header proibido: '{name}'"
            )));
        }

        let value_lower = value.to_ascii_lowercase();
        for marker in FORBIDDEN_VALUE_MARKERS {
            if value_lower.contains(marker) {
                return Err(P4AeadError::CleartextKeyMaterialForbidden(format!(
                    "valor do metadado '{name}' contém marcador de chave em claro"
                )));
            }
        }

        for token in value.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            if let Ok(cid) = HashtreeCid::from_nhash(token) {
                if cid.key.is_some() {
                    return Err(P4AeadError::CleartextKeyMaterialForbidden(format!(
                        "valor do metadado '{name}' contém chave CHK em claro em nhash"
                    )));
                }
            }
        }

        for &key_bytes in forbidden_key_materials {
            let key_hex = hex::encode(key_bytes);
            let key_b64_std = encode_base64(key_bytes, false, true);
            let key_b64_nopad = encode_base64(key_bytes, false, false);
            let key_b64_url = encode_base64(key_bytes, true, false);
            if value_lower.contains(&key_hex)
                || value.contains(&key_b64_std)
                || value.contains(&key_b64_nopad)
                || value.contains(&key_b64_url)
            {
                return Err(P4AeadError::CleartextKeyMaterialForbidden(format!(
                    "valor do metadado '{name}' vaza material de chave em claro"
                )));
            }
        }
    }
    Ok(())
}

fn encode_base64(input: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alphabet = if url_safe { URL } else { STD };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[((n >> 18) & 0x3f) as usize] as char);
        out.push(alphabet[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[((n >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(n & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}
