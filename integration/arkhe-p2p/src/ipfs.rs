//! Contratos e implementação da Fase 4A (P4): envelope AEAD client-side
//! (`XChaCha20-Poly1305` + `BLAKE3`), pinning IPFS Kubo (`/api/v0/add` +
//! `/api/v0/pin/add` + `/api/v0/cat`) e verificação fail-closed de deals Filecoin
//! (até a Fase 4B Lotus/Boost).

use crate::{EndpointPolicy, Error, Limits};
use async_trait::async_trait;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio_util::io::StreamReader;
use url::Url;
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

const DEFAULT_KUBO_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CID_LEN: usize = 128;
pub(crate) const MAX_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;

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

fn build_canonical_aad(caller_aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENVELOPE_AAD_DOMAIN_V1.len() + 8 + caller_aad.len());
    out.extend_from_slice(ENVELOPE_AAD_DOMAIN_V1);
    out.extend_from_slice(&(caller_aad.len() as u64).to_le_bytes());
    out.extend_from_slice(caller_aad);
    out
}

fn validate_ipfs_cid(cid: &str) -> Result<(), Error> {
    if cid.is_empty()
        || cid.len() > MAX_CID_LEN
        || !cid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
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

impl EncryptedBlobEnvelope {
    /// Cifra `plaintext` client-side com XChaCha20-Poly1305 usando nonce CSPRNG de 192 bits
    /// e calcula compromissos BLAKE3 tanto para o plaintext quanto para o ciphertext.
    pub fn seal(plaintext: &[u8], key: &AeadKey, aad: &[u8]) -> Result<Self, Error> {
        let mut nonce = [0u8; AEAD_NONCE_BYTES];
        getrandom::getrandom(&mut nonce).map_err(|_| Error::AeadEncryptionFailed)?;
        Self::seal_with_nonce(plaintext, key, nonce, aad)
    }

    /// Variante determinística para vetores de teste e paridade inter-linguagem Rust/JS.
    pub fn seal_with_nonce(
        plaintext: &[u8],
        key: &AeadKey,
        nonce: [u8; AEAD_NONCE_BYTES],
        aad: &[u8],
    ) -> Result<Self, Error> {
        let plaintext_blake3 = *blake3::hash(plaintext).as_bytes();
        let canonical_aad = build_canonical_aad(aad);
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &canonical_aad,
                },
            )
            .map_err(|_| Error::AeadEncryptionFailed)?;
        let ciphertext_blake3 = *blake3::hash(&ciphertext).as_bytes();

        Ok(Self {
            version: ENVELOPE_VERSION_V1,
            algorithm: AEAD_ALGORITHM_XCHACHA20_POLY1305.to_owned(),
            nonce,
            ciphertext,
            ciphertext_blake3,
            plaintext_blake3,
            plaintext_len: plaintext.len() as u64,
            aad: aad.to_vec(),
        })
    }

    /// Valida cabeçalho, tamanho mínimo de tag Poly1305 e digest `ciphertext_blake3`
    /// em tempo constante antes de qualquer envio ou decifragem.
    pub fn validate_ciphertext_integrity(&self) -> Result<(), Error> {
        let descriptor = EncryptedBlobDescriptor::from(self);
        descriptor.validate_ciphertext(&self.ciphertext)
    }

    /// Valida `ciphertext_blake3`, autentica/decifra com XChaCha20-Poly1305 e valida
    /// `plaintext_blake3` em tempo constante antes de devolver os bytes.
    pub fn open(&self, key: &AeadKey) -> Result<Vec<u8>, Error> {
        EncryptedBlobDescriptor::from(self).verify_and_decrypt(&self.ciphertext, key)
    }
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

impl EncryptedBlobDescriptor {
    /// Valida metadados estruturais e o digest `ciphertext_blake3` em tempo constante.
    pub fn validate_ciphertext(&self, ciphertext: &[u8]) -> Result<(), Error> {
        if self.version != ENVELOPE_VERSION_V1
            || self.algorithm != AEAD_ALGORITHM_XCHACHA20_POLY1305
        {
            return Err(Error::InvalidInput);
        }
        let expected_ciphertext_len = self
            .plaintext_len
            .checked_add(AEAD_TAG_BYTES as u64)
            .ok_or(Error::InvalidInput)?;
        if self.ciphertext_len != expected_ciphertext_len
            || ciphertext.len() < AEAD_TAG_BYTES
            || ciphertext.len() as u64 != self.ciphertext_len
        {
            return Err(Error::CiphertextBlake3Mismatch);
        }

        let actual_ciphertext_hash = blake3::hash(ciphertext);
        let expected_ciphertext_hash = blake3::Hash::from(self.ciphertext_blake3);
        if actual_ciphertext_hash != expected_ciphertext_hash {
            return Err(Error::CiphertextBlake3Mismatch);
        }
        Ok(())
    }

    /// Executa a verificação completa fail-closed:
    /// 1) `ciphertext_blake3` em tempo constante;
    /// 2) autenticação e decifragem AEAD `XChaCha20-Poly1305`;
    /// 3) `plaintext_blake3` em tempo constante + comprimento exato.
    pub fn verify_and_decrypt(&self, ciphertext: &[u8], key: &AeadKey) -> Result<Vec<u8>, Error> {
        self.validate_ciphertext(ciphertext)?;

        let canonical_aad = build_canonical_aad(&self.aad);
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&self.nonce),
                Payload {
                    msg: ciphertext,
                    aad: &canonical_aad,
                },
            )
            .map_err(|_| Error::AeadAuthenticationFailed)?;

        if plaintext.len() as u64 != self.plaintext_len {
            return Err(Error::PlaintextBlake3Mismatch);
        }

        let actual_plaintext_hash = blake3::hash(&plaintext);
        let expected_plaintext_hash = blake3::Hash::from(self.plaintext_blake3);
        if actual_plaintext_hash != expected_plaintext_hash {
            return Err(Error::PlaintextBlake3Mismatch);
        }

        Ok(plaintext)
    }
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
    pub api_url: Url,
    pub policy: EndpointPolicy,
    pub limits: Limits,
}

#[derive(Deserialize)]
struct KuboAddResponse {
    #[serde(rename = "Hash")]
    hash: String,
    #[serde(rename = "Size", default)]
    size: Option<String>,
}

#[derive(Deserialize)]
struct KuboPinAddResponse {
    #[serde(rename = "Pins", default)]
    pins: Vec<String>,
}

/// Resultado interno de escrita e pinning confirmado de ciphertext no IPFS Kubo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KuboPinnedObject {
    pub(crate) cid: String,
    pub(crate) size_bytes: u64,
}

/// Lê o corpo de uma resposta HTTP impondo teto estrito de bytes e deadline total (fail-closed).
pub(crate) async fn read_bounded_body(
    response: reqwest::Response,
    max_bytes: usize,
    deadline: Duration,
) -> Result<Vec<u8>, Error> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(Error::TooLarge);
        }
    }
    tokio::time::timeout(deadline, async {
        let stream = response.bytes_stream().map_err(std::io::Error::other);
        let mut reader = StreamReader::new(stream);
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if n > max_bytes.saturating_sub(out.len()) {
                return Err(Error::TooLarge);
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Cliente HTTP endurecido para IPFS Kubo RPC (`/api/v0/add`, `/api/v0/pin/add`, `/api/v0/cat`)
/// com cifragem AEAD client-side obrigatória e verificação dupla BLAKE3.
#[derive(Clone, Debug)]
pub struct IpfsKuboClient {
    client: reqwest::Client,
    api_url: Url,
    limits: Limits,
}

impl IpfsKuboClient {
    /// Constrói um cliente IPFS Kubo validando `EndpointPolicy` e `Limits` (fail-closed).
    pub fn new(config: IpfsKuboConfig) -> Result<Self, Error> {
        let limits = config.limits.validate()?;
        if !config.policy.allows(&config.api_url, false) || config.api_url.query().is_some() {
            return Err(Error::InvalidInput);
        }
        let client = arkhe_core::egress::build_hardened_http_client(
            limits.deadline,
            DEFAULT_KUBO_CONNECT_TIMEOUT,
            config.policy.allow_cleartext_loopback,
        )?;
        Ok(Self {
            client,
            api_url: config.api_url,
            limits,
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, Error> {
        let mut base = self.api_url.clone();
        base.set_path(path);
        base.set_query(None);
        Ok(base)
    }

    fn build_multipart_ciphertext_body(ciphertext: &[u8]) -> Result<(String, Vec<u8>), Error> {
        let mut boundary_rand = [0u8; 16];
        getrandom::getrandom(&mut boundary_rand).map_err(|_| Error::AeadEncryptionFailed)?;
        let boundary = format!("----ArkheIpfsKuboBoundary{}", hex::encode(boundary_rand));

        let mut body = Vec::with_capacity(ciphertext.len() + 256);
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"file\"; filename=\"encrypted.bin\"\r\n",
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(ciphertext);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        Ok((boundary, body))
    }

    /// Envia ciphertext pré-validado para `/api/v0/add` e confirma pinning explícito em `/api/v0/pin/add`
    /// usando cliente HTTP endurecido e leitura limitada de respostas JSON.
    pub(crate) async fn add_and_pin_ciphertext(
        &self,
        ciphertext: &[u8],
    ) -> Result<KuboPinnedObject, Error> {
        if ciphertext.len() > self.limits.max_bytes {
            return Err(Error::TooLarge);
        }

        // 1. POST /api/v0/add?pin=false&cid-version=1 enviando apenas o ciphertext.
        let mut add_url = self.endpoint("/api/v0/add")?;
        add_url
            .query_pairs_mut()
            .append_pair("pin", "false")
            .append_pair("cid-version", "1");
        let (boundary, multipart_body) = Self::build_multipart_ciphertext_body(ciphertext)?;

        let add_resp = tokio::time::timeout(
            self.limits.deadline,
            self.client
                .post(add_url)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(multipart_body)
                .send(),
        )
        .await
        .map_err(|_| Error::Timeout)??;

        let add_status = add_resp.status();
        if !add_status.is_success() {
            return Err(Error::IpfsPinningFailed(format!(
                "/api/v0/add returned HTTP {}",
                add_status.as_u16()
            )));
        }

        let add_bytes =
            read_bounded_body(add_resp, MAX_CONTROL_RESPONSE_BYTES, self.limits.deadline).await?;
        let parsed_add: KuboAddResponse = serde_json::from_slice(&add_bytes).map_err(|err| {
            Error::IpfsPinningFailed(format!("invalid /api/v0/add JSON response: {err}"))
        })?;
        validate_ipfs_cid(&parsed_add.hash)?;

        // 2. POST /api/v0/pin/add?arg=<cid> confirmando pinning explícito.
        let mut pin_url = self.endpoint("/api/v0/pin/add")?;
        pin_url
            .query_pairs_mut()
            .append_pair("arg", &parsed_add.hash);

        let pin_resp = tokio::time::timeout(self.limits.deadline, self.client.post(pin_url).send())
            .await
            .map_err(|_| Error::Timeout)??;
        let pin_status = pin_resp.status();
        if !pin_status.is_success() {
            return Err(Error::IpfsPinningFailed(format!(
                "/api/v0/pin/add returned HTTP {}",
                pin_status.as_u16()
            )));
        }

        let pin_bytes =
            read_bounded_body(pin_resp, MAX_CONTROL_RESPONSE_BYTES, self.limits.deadline).await?;
        let parsed_pin: KuboPinAddResponse = serde_json::from_slice(&pin_bytes).map_err(|err| {
            Error::IpfsPinningFailed(format!("invalid /api/v0/pin/add JSON response: {err}"))
        })?;
        if !parsed_pin.pins.iter().any(|p| p == &parsed_add.hash) {
            return Err(Error::IpfsPinningFailed(format!(
                "CID {} absent from /api/v0/pin/add confirmation",
                parsed_add.hash
            )));
        }

        let size_bytes = parsed_add
            .size
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(ciphertext.len() as u64);

        Ok(KuboPinnedObject {
            cid: parsed_add.hash,
            size_bytes,
        })
    }

    /// Baixa o ciphertext bruto via `/api/v0/cat?arg=<cid>` com teto estrito de bytes e deadline.
    pub(crate) async fn fetch_ciphertext(&self, cid: &str) -> Result<Vec<u8>, Error> {
        validate_ipfs_cid(cid)?;

        let mut cat_url = self.endpoint("/api/v0/cat")?;
        cat_url.query_pairs_mut().append_pair("arg", cid);

        let cat_resp = tokio::time::timeout(self.limits.deadline, self.client.post(cat_url).send())
            .await
            .map_err(|_| Error::Timeout)??;
        let status = cat_resp.status();
        if !status.is_success() {
            return Err(Error::HttpStatus(status.as_u16()));
        }

        read_bounded_body(cat_resp, self.limits.max_bytes, self.limits.deadline).await
    }
}

#[async_trait]
impl IpfsPinningPort for IpfsKuboClient {
    async fn upload_and_pin_plaintext(
        &self,
        plaintext: &[u8],
        key: &AeadKey,
        aad: &[u8],
    ) -> Result<PinnedEncryptedBlob, Error> {
        let expected_ciphertext_len = plaintext
            .len()
            .checked_add(AEAD_TAG_BYTES)
            .ok_or(Error::TooLarge)?;
        if expected_ciphertext_len > self.limits.max_bytes {
            return Err(Error::TooLarge);
        }

        // Cifragem AEAD client-side obrigatória ANTES de qualquer chamada de rede.
        let envelope = EncryptedBlobEnvelope::seal(plaintext, key, aad)?;
        let descriptor = EncryptedBlobDescriptor::from(&envelope);
        let receipt = self.pin_encrypted_blob(&envelope).await?;
        Ok(PinnedEncryptedBlob {
            receipt,
            descriptor,
        })
    }

    async fn pin_encrypted_blob(
        &self,
        envelope: &EncryptedBlobEnvelope,
    ) -> Result<IpfsPinReceipt, Error> {
        if envelope.ciphertext.len() > self.limits.max_bytes {
            return Err(Error::TooLarge);
        }
        envelope.validate_ciphertext_integrity()?;

        let pinned = self.add_and_pin_ciphertext(&envelope.ciphertext).await?;

        Ok(IpfsPinReceipt {
            cid: pinned.cid,
            pinned: true,
            ciphertext_blake3: envelope.ciphertext_blake3,
            plaintext_blake3: envelope.plaintext_blake3,
            ciphertext_len: envelope.ciphertext.len() as u64,
            plaintext_len: envelope.plaintext_len,
        })
    }

    async fn fetch_and_decrypt(
        &self,
        cid: &str,
        descriptor: &EncryptedBlobDescriptor,
        key: &AeadKey,
    ) -> Result<Vec<u8>, Error> {
        if descriptor.ciphertext_len > self.limits.max_bytes as u64 {
            return Err(Error::TooLarge);
        }

        let ciphertext = self.fetch_ciphertext(cid).await?;
        descriptor.verify_and_decrypt(&ciphertext, key)
    }
}
