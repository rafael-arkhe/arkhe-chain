//! Interfaces e primitivas canônicas de transporte e handshake híbrido pós-quântico (PQC)
//! para o `omninode` (Lote 3A da migração PQC pós-2027).
//!
//! # Primitivas Combinadas
//! - **KEM híbrido de aplicação/handshake:** `X25519` (`x25519-dalek`) + `ML-KEM-1024`
//!   (FIPS 203 via `arkhe-pqc-core`), combinados por `BLAKE3 derive_key` com separação de
//!   domínio e tag de confirmação de chave em tempo constante (*fail-closed* contra
//!   adulteração de ciphertext).
//! - **KEM híbrido TLS 1.3 (`rustls` / `aws_lc_rs`):** `X25519MLKEM768` (IETF hybrid KEM),
//!   priorizado em [`PqcTransportMode::HybridPreferred`] e exclusivo em
//!   [`PqcTransportMode::PqcStrict`].
//! - **Prova de identidade híbrida:** `Ed25519` (`ed25519-dalek::VerifyingKey::verify_strict`)
//!   + `ML-DSA-65` (FIPS 204 via `arkhe-pqc-core` com contexto não-vazio obrigatório).
//! - **WireGuard PQ-PSK:** derivação determinística de `PresharedKey` (32 bytes, zerada na
//!   saída de escopo) a partir do segredo compartilhado `ML-KEM-1024` + chaves públicas
//!   Curve25519 ordenadas canonicamente + rótulo de contexto.

use std::fmt;
use std::sync::Arc;

use arkhe_core::Zeroizing;
use arkhe_pqc_core::{
    generate_ml_dsa_65_keypair, keygen_ml_dsa_65_from_seed, verify_ml_dsa_65, MlDsa65PrivateKey,
    MlDsa65PublicKey, MlKem1024EncapsKey, MlKem1024KeyPair, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
    ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, ML_KEM_1024_SS_LEN,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rustls::crypto::aws_lc_rs;
use rustls::NamedGroup;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

/// Variável de ambiente que ativa o modo PQC estrito (*fail-closed*) no `omninode`.
pub const ENV_OMNINODE_PQC_STRICT: &str = "OMNINODE_PQC_STRICT";

/// Separador de domínio BLAKE3 para combinação `X25519 + ML-KEM-1024`.
pub const HYBRID_KEM_COMBINER_DOMAIN: &str = "ARKHE:OMNINODE:HYBRID-KEM:X25519-MLKEM1024:v1";

/// Separador de domínio BLAKE3 para tag de confirmação de chave do KEM híbrido.
pub const HYBRID_KEM_CONFIRM_DOMAIN: &str = "ARKHE:OMNINODE:HYBRID-KEM-CONFIRM:X25519-MLKEM1024:v1";

/// Separador de domínio BLAKE3 para derivação de `PresharedKey` WireGuard pós-quântica.
pub const WIREGUARD_PQ_PSK_DOMAIN: &str = "ARKHE:OMNINODE:WIREGUARD-PQ-PSK:MLKEM1024:v1";

/// Contexto FIPS 204 canônico para assinaturas `ML-DSA-65` de provas de identidade de transporte.
pub const HYBRID_IDENTITY_ML_DSA_CONTEXT: &[u8] = b"arkhe-omninode-hybrid-id-v1";

/// Identificador canônico do suite KEM híbrido de aplicação (`X25519 + ML-KEM-1024`).
pub const HYBRID_KEM_SUITE_ID: &str = "x25519+ml-kem-1024";

/// Identificador canônico do suite de assinatura híbrida (`Ed25519 + ML-DSA-65`).
pub const HYBRID_SIG_SUITE_ID: &str = "ed25519+ml-dsa-65";

/// Identificador canônico do grupo KEM híbrido TLS 1.3 suportado pelo `rustls` (`aws_lc_rs`).
pub const TLS_HYBRID_KEM_GROUP_LABEL: &str = "X25519MLKEM768";

/// Comparação em tempo constante para fatias de tamanho fixo de 32 bytes.
#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifica em tempo constante se um array de 32 bytes é todo nulo.
#[inline]
fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

/// Modo operacional da política PQC de transporte do `omninode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqcTransportMode {
    /// Modo de transição: prioriza KEM híbrido (`X25519MLKEM768` / `X25519+ML-KEM-1024`)
    /// e valida provas híbridas sempre que apresentadas, permitindo interoperabilidade
    /// controlada com pares clássicos.
    #[default]
    HybridPreferred,
    /// Modo estrito (*fail-closed*): exige KEM híbrido pós-quântico, prova de identidade
    /// `Ed25519 + ML-DSA-65` e PQ-PSK em túneis WireGuard, rejeitando qualquer downgrade clássico.
    PqcStrict,
}

/// Política declarativa de negociação de transporte e handshake PQC híbrido.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PqcTransportPolicy {
    /// Modo ativo (`HybridPreferred` ou `PqcStrict`).
    pub mode: PqcTransportMode,
    /// Exige grupo KEM híbrido `X25519MLKEM768` exclusivo no handshake TLS 1.3.
    pub require_tls_hybrid_kem: bool,
    /// Exige encapsulamento híbrido `X25519 + ML-KEM-1024` no handshake de aplicação (KYA).
    pub require_kya_hybrid_kem: bool,
    /// Exige prova de identidade híbrida `Ed25519 + ML-DSA-65` nas sessões KYA/WebTransport/WS.
    pub require_hybrid_identity_proof: bool,
    /// Exige `PresharedKey` derivada de `ML-KEM-1024` em túneis WireGuard.
    pub require_wireguard_pqc_psk: bool,
}

impl Default for PqcTransportPolicy {
    fn default() -> Self {
        Self::hybrid_preferred()
    }
}

impl PqcTransportPolicy {
    /// Constrói a política padrão de transição com preferência ativa por KEM híbrido PQC.
    #[must_use]
    pub const fn hybrid_preferred() -> Self {
        Self {
            mode: PqcTransportMode::HybridPreferred,
            require_tls_hybrid_kem: false,
            require_kya_hybrid_kem: false,
            require_hybrid_identity_proof: false,
            require_wireguard_pqc_psk: false,
        }
    }

    /// Constrói a política estrita `pqc_strict` (*fail-closed* em qualquer downgrade clássico).
    #[must_use]
    pub const fn pqc_strict() -> Self {
        Self {
            mode: PqcTransportMode::PqcStrict,
            require_tls_hybrid_kem: true,
            require_kya_hybrid_kem: true,
            require_hybrid_identity_proof: true,
            require_wireguard_pqc_psk: true,
        }
    }

    /// Retorna `true` quando o modo `pqc_strict` está ativo.
    #[must_use]
    pub const fn is_pqc_strict(&self) -> bool {
        matches!(self.mode, PqcTransportMode::PqcStrict)
    }

    /// Carrega a política PQC a partir da variável de ambiente [`ENV_OMNINODE_PQC_STRICT`].
    pub fn from_env() -> Result<Self, PqcTransportError> {
        Self::from_env_with_lookup(|var| match std::env::var(var) {
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(PqcTransportError::InvalidConfig(
                format!("{var} contém bytes UTF-8 inválidos"),
            )),
        })
    }

    /// Versão determinística de [`Self::from_env`] com função de leitura injetável.
    pub fn from_env_with_lookup<F>(lookup: F) -> Result<Self, PqcTransportError>
    where
        F: Fn(&'static str) -> Result<Option<String>, PqcTransportError>,
    {
        let Some(raw) = lookup(ENV_OMNINODE_PQC_STRICT)? else {
            return Ok(Self::hybrid_preferred());
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "false" | "0" => Ok(Self::hybrid_preferred()),
            "true" | "1" => Ok(Self::pqc_strict()),
            other => Err(PqcTransportError::InvalidConfig(format!(
                "{ENV_OMNINODE_PQC_STRICT} inválido ('{other}'): utilize true/false ou 1/0"
            ))),
        }
    }

    /// Valida se um grupo de troca de chaves TLS 1.3 negociado atende à política PQC ativa.
    pub fn validate_negotiated_tls_group(
        &self,
        group: NamedGroup,
    ) -> Result<(), PqcTransportError> {
        let is_hybrid_pq = matches!(
            group,
            NamedGroup::X25519MLKEM768
                | NamedGroup::secp256r1MLKEM768
                | NamedGroup::secp384r1MLKEM1024
        );
        if (self.is_pqc_strict() || self.require_tls_hybrid_kem) && !is_hybrid_pq {
            return Err(PqcTransportError::ClassicalDowngradeRejected {
                surface: "tls13_kx_group",
                reason: format!(
                    "grupo clássico '{group:?}' rejeitado sob pqc_strict (exigido {TLS_HYBRID_KEM_GROUP_LABEL})"
                ),
            });
        }
        Ok(())
    }

    /// Constrói o [`rustls::crypto::CryptoProvider`] baseado em `aws_lc_rs` configurado com
    /// `X25519MLKEM768` como grupo primário (em `HybridPreferred`) ou exclusivo (em `PqcStrict`).
    #[must_use]
    pub fn rustls_crypto_provider(&self) -> rustls::crypto::CryptoProvider {
        build_hybrid_tls_crypto_provider(self)
    }
}

/// Erros *fail-closed* emitidos na negociação, encapsulamento ou verificação PQC híbrida.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PqcTransportError {
    #[error("configuração de política PQC inválida: {0}")]
    InvalidConfig(String),

    #[error("downgrade clássico rejeitado em '{surface}' sob pqc_strict (fail-closed): {reason}")]
    ClassicalDowngradeRejected {
        surface: &'static str,
        reason: String,
    },

    #[error("chave pública PQC/híbrida inválida: {reason}")]
    InvalidPublicKey { reason: String },

    #[error("ciphertext ou tag de confirmação KEM híbrido inválido (fail-closed): {reason}")]
    InvalidCiphertext { reason: String },

    #[error("assinatura híbrida Ed25519+ML-DSA-65 inválida (fail-closed): {reason}")]
    InvalidSignature { reason: String },

    #[error("prova de identidade híbrida obrigatória ausente em '{surface}' (fail-closed)")]
    MissingHybridProof { surface: &'static str },

    #[error("PQ-PSK WireGuard obrigatória ausente ou nula para o par '{peer}' (fail-closed)")]
    MissingWireGuardPqcPsk { peer: String },

    #[error("falha no backend criptográfico PQC: {reason}")]
    CryptoBackendError { reason: String },
}

/// Constrói o [`rustls::crypto::CryptoProvider`] `aws_lc_rs` com suporte a `X25519MLKEM768`.
///
/// - Sob `pqc_strict` (ou `require_tls_hybrid_kem`): restringe `kx_groups` exclusivamente a
///   `X25519MLKEM768`, bloqueando qualquer negociação clássica no handshake TLS 1.3.
/// - Sob `hybrid_preferred`: posiciona `X25519MLKEM768` em primeiro lugar seguido pelos grupos
///   clássicos modernos para compatibilidade transitória.
#[must_use]
pub fn build_hybrid_tls_crypto_provider(
    policy: &PqcTransportPolicy,
) -> rustls::crypto::CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    if policy.is_pqc_strict() || policy.require_tls_hybrid_kem {
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    } else {
        provider.kx_groups = vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
    }
    provider
}

/// Constrói um [`rustls::ServerConfig`] TLS 1.3 estrito com o provedor KEM híbrido configurado
/// pela [`PqcTransportPolicy`] e ALPNs informados.
pub fn build_tls13_server_config(
    cert_chain: Vec<rustls_pki_types::CertificateDer<'static>>,
    private_key: rustls_pki_types::PrivateKeyDer<'static>,
    alpn_protocols: Vec<Vec<u8>>,
    policy: &PqcTransportPolicy,
) -> Result<rustls::ServerConfig, PqcTransportError> {
    let provider = Arc::new(build_hybrid_tls_crypto_provider(policy));
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| PqcTransportError::CryptoBackendError {
            reason: format!("falha ao configurar TLS 1.3 servidor: {err}"),
        })?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)
        .map_err(|err| PqcTransportError::CryptoBackendError {
            reason: format!("falha ao carregar certificado TLS 1.3 servidor: {err}"),
        })?;
    cfg.alpn_protocols = alpn_protocols;
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// KEM Híbrido: X25519 + ML-KEM-1024 (via arkhe-pqc-core)
// ---------------------------------------------------------------------------

/// Chave pública híbrida (`X25519` de 32 bytes + `ML-KEM-1024` de 1568 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridKemPublicKey {
    pub suite: String,
    pub x25519_public_hex: String,
    pub ml_kem_1024_ek_hex: String,
}

impl HybridKemPublicKey {
    /// Decodifica e valida ambas as chaves públicas (`X25519` e `ML-KEM-1024`).
    pub fn decode(&self) -> Result<(X25519PublicKey, MlKem1024EncapsKey), PqcTransportError> {
        if self.suite != HYBRID_KEM_SUITE_ID {
            return Err(PqcTransportError::InvalidPublicKey {
                reason: format!(
                    "suite KEM divergente: esperado '{HYBRID_KEM_SUITE_ID}', recebido '{}'",
                    self.suite
                ),
            });
        }
        let x_bytes = hex::decode(&self.x25519_public_hex).map_err(|err| {
            PqcTransportError::InvalidPublicKey {
                reason: format!("chave pública X25519 hex inválida: {err}"),
            }
        })?;
        let x_arr: [u8; 32] =
            x_bytes
                .try_into()
                .map_err(|_| PqcTransportError::InvalidPublicKey {
                    reason: "chave pública X25519 deve ter exatamente 32 bytes".to_string(),
                })?;
        if is_all_zero_32(&x_arr) {
            return Err(PqcTransportError::InvalidPublicKey {
                reason: "chave pública X25519 nula (ponto de baixa ordem) rejeitada".to_string(),
            });
        }
        let ek_bytes = hex::decode(&self.ml_kem_1024_ek_hex).map_err(|err| {
            PqcTransportError::InvalidPublicKey {
                reason: format!("chave de encapsulamento ML-KEM-1024 hex inválida: {err}"),
            }
        })?;
        if ek_bytes.len() != ML_KEM_1024_EK_LEN {
            return Err(PqcTransportError::InvalidPublicKey {
                reason: format!(
                    "chave ML-KEM-1024 deve ter {ML_KEM_1024_EK_LEN} bytes, obtido {}",
                    ek_bytes.len()
                ),
            });
        }
        let ek = MlKem1024EncapsKey::from_bytes(&ek_bytes).map_err(|err| {
            PqcTransportError::InvalidPublicKey {
                reason: format!("chave ML-KEM-1024 inválida: {err}"),
            }
        })?;
        Ok((X25519PublicKey::from(x_arr), ek))
    }
}

/// Par de chaves híbrido (`X25519` + `ML-KEM-1024`) mantido pelo receptor do handshake.
pub struct HybridKemKeyPair {
    x25519_secret: X25519StaticSecret,
    ml_kem_1024: MlKem1024KeyPair,
}

impl HybridKemKeyPair {
    /// Gera um novo par de chaves híbrido `X25519 + ML-KEM-1024` usando `OsRng`.
    pub fn generate() -> Result<Self, PqcTransportError> {
        let x25519_secret = X25519StaticSecret::random_from_rng(OsRng);
        let ml_kem_1024 =
            MlKem1024KeyPair::generate().map_err(|err| PqcTransportError::CryptoBackendError {
                reason: format!("falha ao gerar par ML-KEM-1024: {err}"),
            })?;
        Ok(Self {
            x25519_secret,
            ml_kem_1024,
        })
    }

    /// Exporta a chave pública híbrida serializável.
    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        let x_pub = X25519PublicKey::from(&self.x25519_secret);
        HybridKemPublicKey {
            suite: HYBRID_KEM_SUITE_ID.to_string(),
            x25519_public_hex: hex::encode(x_pub.as_bytes()),
            ml_kem_1024_ek_hex: hex::encode(self.ml_kem_1024.encaps_key_bytes()),
        }
    }
}

/// Envelope de ciphertext do KEM híbrido (`X25519` efêmero + `ML-KEM-1024` + tag de confirmação).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridKemCiphertextBundle {
    pub suite: String,
    pub ephemeral_x25519_public_hex: String,
    pub ml_kem_1024_ciphertext_hex: String,
    pub key_confirmation_tag_hex: String,
}

/// Segredo compartilhado híbrido de 32 bytes protegido por [`Zeroizing`].
#[derive(Clone)]
pub struct HybridSharedSecret {
    secret: Zeroizing<[u8; 32]>,
    ml_kem_raw: Zeroizing<[u8; ML_KEM_1024_SS_LEN]>,
}

impl HybridSharedSecret {
    /// Retorna os 32 bytes do segredo compartilhado combinado (`X25519 + ML-KEM-1024`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Retorna o componente bruto `ML-KEM-1024` (32 bytes) para derivação de WireGuard PQ-PSK.
    #[must_use]
    pub fn ml_kem_1024_shared_secret(&self) -> &[u8; ML_KEM_1024_SS_LEN] {
        &self.ml_kem_raw
    }

    /// Digest público BLAKE3 (hex) do segredo de sessão para auditoria sem vazar o segredo.
    #[must_use]
    pub fn session_key_digest_hex(&self) -> String {
        let digest = blake3::derive_key("ARKHE:OMNINODE:HYBRID-KEM-AUDIT-DIGEST:v1", &*self.secret);
        hex::encode(digest)
    }
}

impl fmt::Debug for HybridSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSharedSecret")
            .field("digest", &self.session_key_digest_hex())
            .finish()
    }
}

fn combine_hybrid_kem_secrets(
    x25519_ss: &[u8; 32],
    ml_kem_ss: &[u8; ML_KEM_1024_SS_LEN],
    initiator_x25519_pk: &[u8; 32],
    responder_x25519_pk: &[u8; 32],
    ml_kem_ct: &[u8],
    transcript_context: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut material = Zeroizing::new(Vec::with_capacity(
        32 + ML_KEM_1024_SS_LEN + 32 + 32 + ml_kem_ct.len() + transcript_context.len(),
    ));
    material.extend_from_slice(x25519_ss);
    material.extend_from_slice(ml_kem_ss);
    material.extend_from_slice(initiator_x25519_pk);
    material.extend_from_slice(responder_x25519_pk);
    material.extend_from_slice(ml_kem_ct);
    material.extend_from_slice(transcript_context);
    Zeroizing::new(blake3::derive_key(HYBRID_KEM_COMBINER_DOMAIN, &material))
}

fn compute_key_confirmation_tag(combined_secret: &[u8; 32], transcript_context: &[u8]) -> [u8; 32] {
    let mut input = Zeroizing::new(Vec::with_capacity(32 + transcript_context.len()));
    input.extend_from_slice(combined_secret);
    input.extend_from_slice(transcript_context);
    blake3::derive_key(HYBRID_KEM_CONFIRM_DOMAIN, &input)
}

/// Motor de handshake KEM híbrido (`X25519 + ML-KEM-1024`) com confirmação de chave
/// explícita (*fail-closed* contra adulteração de ciphertext).
pub struct HybridKemHandshake;

impl HybridKemHandshake {
    /// Encapsula um segredo híbrido contra a chave pública `responder_pk`, vinculando-o
    /// ao `transcript_context` (ex.: `peer_id || challenge || mandate_digest`).
    pub fn encapsulate(
        responder_pk: &HybridKemPublicKey,
        transcript_context: &[u8],
    ) -> Result<(HybridKemCiphertextBundle, HybridSharedSecret), PqcTransportError> {
        let (responder_x_pk, ml_kem_ek) = responder_pk.decode()?;

        let eph_x_secret = X25519StaticSecret::random_from_rng(OsRng);
        let eph_x_public = X25519PublicKey::from(&eph_x_secret);
        let x_ss = eph_x_secret.diffie_hellman(&responder_x_pk);
        if is_all_zero_32(x_ss.as_bytes()) {
            return Err(PqcTransportError::InvalidPublicKey {
                reason: "segredo compartilhado X25519 degenerado (all-zero) rejeitado".to_string(),
            });
        }

        let (ml_kem_ss, ml_kem_ct) =
            ml_kem_ek
                .encapsulate()
                .map_err(|err| PqcTransportError::CryptoBackendError {
                    reason: format!("falha ao encapsular ML-KEM-1024: {err}"),
                })?;

        let combined = combine_hybrid_kem_secrets(
            x_ss.as_bytes(),
            &ml_kem_ss,
            eph_x_public.as_bytes(),
            responder_x_pk.as_bytes(),
            &ml_kem_ct,
            transcript_context,
        );
        let tag = compute_key_confirmation_tag(&combined, transcript_context);

        let bundle = HybridKemCiphertextBundle {
            suite: HYBRID_KEM_SUITE_ID.to_string(),
            ephemeral_x25519_public_hex: hex::encode(eph_x_public.as_bytes()),
            ml_kem_1024_ciphertext_hex: hex::encode(ml_kem_ct),
            key_confirmation_tag_hex: hex::encode(tag),
        };
        let shared = HybridSharedSecret {
            secret: combined,
            ml_kem_raw: Zeroizing::new(ml_kem_ss),
        };
        Ok((bundle, shared))
    }

    /// Desencapsula `bundle` usando `responder_kp` e verifica em tempo constante a tag de
    /// confirmação de chave vinculada ao `transcript_context` (detectando qualquer adulteração
    /// no ciphertext `ML-KEM-1024`, na chave `X25519` efêmera ou no contexto).
    pub fn decapsulate(
        responder_kp: &HybridKemKeyPair,
        bundle: &HybridKemCiphertextBundle,
        transcript_context: &[u8],
    ) -> Result<HybridSharedSecret, PqcTransportError> {
        if bundle.suite != HYBRID_KEM_SUITE_ID {
            return Err(PqcTransportError::InvalidCiphertext {
                reason: format!(
                    "suite KEM divergente: esperado '{HYBRID_KEM_SUITE_ID}', recebido '{}'",
                    bundle.suite
                ),
            });
        }
        let eph_bytes = hex::decode(&bundle.ephemeral_x25519_public_hex).map_err(|err| {
            PqcTransportError::InvalidCiphertext {
                reason: format!("chave efêmera X25519 hex inválida: {err}"),
            }
        })?;
        let eph_arr: [u8; 32] =
            eph_bytes
                .try_into()
                .map_err(|_| PqcTransportError::InvalidCiphertext {
                    reason: "chave efêmera X25519 deve ter 32 bytes".to_string(),
                })?;
        if is_all_zero_32(&eph_arr) {
            return Err(PqcTransportError::InvalidCiphertext {
                reason: "chave efêmera X25519 nula rejeitada".to_string(),
            });
        }
        let eph_x_pk = X25519PublicKey::from(eph_arr);

        let ct_bytes = hex::decode(&bundle.ml_kem_1024_ciphertext_hex).map_err(|err| {
            PqcTransportError::InvalidCiphertext {
                reason: format!("ciphertext ML-KEM-1024 hex inválido: {err}"),
            }
        })?;
        if ct_bytes.len() != ML_KEM_1024_CT_LEN {
            return Err(PqcTransportError::InvalidCiphertext {
                reason: format!(
                    "ciphertext ML-KEM-1024 deve ter {ML_KEM_1024_CT_LEN} bytes, obtido {}",
                    ct_bytes.len()
                ),
            });
        }

        let tag_bytes = hex::decode(&bundle.key_confirmation_tag_hex).map_err(|err| {
            PqcTransportError::InvalidCiphertext {
                reason: format!("tag de confirmação hex inválida: {err}"),
            }
        })?;
        let expected_tag: [u8; 32] =
            tag_bytes
                .try_into()
                .map_err(|_| PqcTransportError::InvalidCiphertext {
                    reason: "tag de confirmação deve ter 32 bytes".to_string(),
                })?;

        let responder_x_pk = X25519PublicKey::from(&responder_kp.x25519_secret);
        let x_ss = responder_kp.x25519_secret.diffie_hellman(&eph_x_pk);
        if is_all_zero_32(x_ss.as_bytes()) {
            return Err(PqcTransportError::InvalidCiphertext {
                reason: "segredo compartilhado X25519 degenerado rejeitado".to_string(),
            });
        }

        let ml_kem_ss = responder_kp
            .ml_kem_1024
            .decapsulate(&ct_bytes)
            .map_err(|err| PqcTransportError::InvalidCiphertext {
                reason: format!("falha ao desencapsular ML-KEM-1024: {err}"),
            })?;

        let combined = combine_hybrid_kem_secrets(
            x_ss.as_bytes(),
            &ml_kem_ss,
            eph_x_pk.as_bytes(),
            responder_x_pk.as_bytes(),
            &ct_bytes,
            transcript_context,
        );
        let computed_tag = compute_key_confirmation_tag(&combined, transcript_context);
        if !ct_eq_32(&computed_tag, &expected_tag) {
            return Err(PqcTransportError::InvalidCiphertext {
                reason: "tag de confirmação divergente (ciphertext ML-KEM-1024 ou chave efêmera X25519 adulterada)".to_string(),
            });
        }

        Ok(HybridSharedSecret {
            secret: combined,
            ml_kem_raw: Zeroizing::new(ml_kem_ss),
        })
    }
}

// ---------------------------------------------------------------------------
// Prova de Identidade Híbrida: Ed25519 + ML-DSA-65 (via arkhe-pqc-core)
// ---------------------------------------------------------------------------

/// Par de chaves de identidade híbrida (`Ed25519` + `ML-DSA-65`).
pub struct HybridIdentityKeyPair {
    ed25519: SigningKey,
    ml_dsa_65_pk: MlDsa65PublicKey,
    ml_dsa_65_sk: MlDsa65PrivateKey,
}

impl HybridIdentityKeyPair {
    /// Gera um novo par híbrido `Ed25519 + ML-DSA-65` usando CSPRNG do sistema.
    pub fn generate() -> Result<Self, PqcTransportError> {
        let ed25519 = SigningKey::generate(&mut OsRng);
        let (ml_dsa_65_pk, ml_dsa_65_sk) =
            generate_ml_dsa_65_keypair().map_err(|err| PqcTransportError::CryptoBackendError {
                reason: format!("falha ao gerar par ML-DSA-65: {err}"),
            })?;
        Ok(Self {
            ed25519,
            ml_dsa_65_pk,
            ml_dsa_65_sk,
        })
    }

    /// Constrói um par híbrido determinístico a partir de uma chave `Ed25519` existente e uma
    /// semente de 32 bytes para `ML-DSA-65`.
    #[must_use]
    pub fn from_ed25519_and_ml_dsa_seed(ed25519: SigningKey, ml_dsa_seed: &[u8; 32]) -> Self {
        let (ml_dsa_65_pk, ml_dsa_65_sk) = keygen_ml_dsa_65_from_seed(ml_dsa_seed);
        Self {
            ed25519,
            ml_dsa_65_pk,
            ml_dsa_65_sk,
        }
    }

    /// Retorna os 32 bytes da chave pública `Ed25519`.
    #[must_use]
    pub fn ed25519_public_key_bytes(&self) -> [u8; 32] {
        self.ed25519.verifying_key().to_bytes()
    }

    /// Retorna os 1952 bytes da chave pública `ML-DSA-65`.
    #[must_use]
    pub fn ml_dsa_65_public_key_bytes(&self) -> [u8; ML_DSA_65_PK_LEN] {
        self.ml_dsa_65_pk.to_bytes()
    }

    /// Emite uma [`HybridIdentityProof`] assinando `message` simultaneamente com `Ed25519`
    /// e `ML-DSA-65` (sob `context` FIPS 204 explícito não-vazio).
    pub fn sign_proof(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<HybridIdentityProof, PqcTransportError> {
        let ed_sig = self.ed25519.sign(message);
        let ml_sig = self.ml_dsa_65_sk.sign(message, context).map_err(|err| {
            PqcTransportError::CryptoBackendError {
                reason: format!("falha ao assinar ML-DSA-65: {err}"),
            }
        })?;
        Ok(HybridIdentityProof {
            suite: HYBRID_SIG_SUITE_ID.to_string(),
            ed25519_public_key_hex: hex::encode(self.ed25519_public_key_bytes()),
            ed25519_signature_hex: hex::encode(ed_sig.to_bytes()),
            ml_dsa_65_public_key_hex: hex::encode(self.ml_dsa_65_public_key_bytes()),
            ml_dsa_65_signature_hex: hex::encode(ml_sig),
        })
    }
}

/// Prova de identidade híbrida serializável (`Ed25519 + ML-DSA-65`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridIdentityProof {
    pub suite: String,
    pub ed25519_public_key_hex: String,
    pub ed25519_signature_hex: String,
    pub ml_dsa_65_public_key_hex: String,
    pub ml_dsa_65_signature_hex: String,
}

impl HybridIdentityProof {
    /// Verifica *fail-closed* ambas as assinaturas (`Ed25519` estrita + `ML-DSA-65` com contexto
    /// FIPS 204 obrigatório) sobre `message`.
    ///
    /// Quando `expected_ed25519_pubkey` é informado, valida em tempo constante que a chave pública
    /// `Ed25519` da prova corresponde exatamente à identidade esperada (ex.: derivada do `did:key`
    /// ou do `PeerId`).
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        expected_ed25519_pubkey: Option<&[u8; 32]>,
    ) -> Result<(), PqcTransportError> {
        if self.suite != HYBRID_SIG_SUITE_ID {
            return Err(PqcTransportError::InvalidSignature {
                reason: format!(
                    "suite de assinatura divergente: esperado '{HYBRID_SIG_SUITE_ID}', recebido '{}'",
                    self.suite
                ),
            });
        }

        let ed_pk_bytes = hex::decode(&self.ed25519_public_key_hex).map_err(|err| {
            PqcTransportError::InvalidPublicKey {
                reason: format!("chave pública Ed25519 hex inválida: {err}"),
            }
        })?;
        let ed_pk_arr: [u8; 32] =
            ed_pk_bytes
                .try_into()
                .map_err(|_| PqcTransportError::InvalidPublicKey {
                    reason: "chave pública Ed25519 deve ter 32 bytes".to_string(),
                })?;
        if let Some(expected) = expected_ed25519_pubkey {
            if !ct_eq_32(&ed_pk_arr, expected) {
                return Err(PqcTransportError::InvalidPublicKey {
                    reason: "chave pública Ed25519 da prova híbrida diverge da identidade esperada"
                        .to_string(),
                });
            }
        }
        let verifying_key = VerifyingKey::from_bytes(&ed_pk_arr).map_err(|err| {
            PqcTransportError::InvalidPublicKey {
                reason: format!("ponto Ed25519 inválido: {err}"),
            }
        })?;
        if verifying_key.is_weak() {
            return Err(PqcTransportError::InvalidPublicKey {
                reason: "chave pública Ed25519 fraca rejeitada".to_string(),
            });
        }

        let ed_sig_bytes = hex::decode(&self.ed25519_signature_hex).map_err(|err| {
            PqcTransportError::InvalidSignature {
                reason: format!("assinatura Ed25519 hex inválida: {err}"),
            }
        })?;
        let ed_sig_arr: [u8; 64] =
            ed_sig_bytes
                .try_into()
                .map_err(|_| PqcTransportError::InvalidSignature {
                    reason: "assinatura Ed25519 deve ter 64 bytes".to_string(),
                })?;
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_arr);
        verifying_key
            .verify_strict(message, &ed_sig)
            .map_err(|err| PqcTransportError::InvalidSignature {
                reason: format!("verificação estrita Ed25519 falhou: {err}"),
            })?;

        let ml_pk_bytes = hex::decode(&self.ml_dsa_65_public_key_hex).map_err(|err| {
            PqcTransportError::InvalidPublicKey {
                reason: format!("chave pública ML-DSA-65 hex inválida: {err}"),
            }
        })?;
        if ml_pk_bytes.len() != ML_DSA_65_PK_LEN {
            return Err(PqcTransportError::InvalidPublicKey {
                reason: format!(
                    "chave pública ML-DSA-65 deve ter {ML_DSA_65_PK_LEN} bytes, obtido {}",
                    ml_pk_bytes.len()
                ),
            });
        }

        let ml_sig_bytes = hex::decode(&self.ml_dsa_65_signature_hex).map_err(|err| {
            PqcTransportError::InvalidSignature {
                reason: format!("assinatura ML-DSA-65 hex inválida: {err}"),
            }
        })?;
        if ml_sig_bytes.len() != ML_DSA_65_SIG_LEN {
            return Err(PqcTransportError::InvalidSignature {
                reason: format!(
                    "assinatura ML-DSA-65 deve ter {ML_DSA_65_SIG_LEN} bytes, obtido {}",
                    ml_sig_bytes.len()
                ),
            });
        }

        verify_ml_dsa_65(&ml_pk_bytes, message, &ml_sig_bytes, context).map_err(|err| {
            PqcTransportError::InvalidSignature {
                reason: format!("verificação FIPS 204 ML-DSA-65 falhou: {err}"),
            }
        })?;

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// WireGuard PQ-PSK derivada de ML-KEM-1024 (BLAKE3 com separação de domínio)
// ---------------------------------------------------------------------------

/// `PresharedKey` (32 bytes) de túnel `WireGuard` derivada de segredo compartilhado
/// `ML-KEM-1024`, protegida por [`Zeroizing`].
#[derive(Clone)]
pub struct WireGuardPqcPsk {
    bytes: Zeroizing<[u8; 32]>,
}

impl WireGuardPqcPsk {
    /// Constrói uma [`WireGuardPqcPsk`] a partir de 32 bytes não-nulos.
    pub fn from_bytes(raw: [u8; 32]) -> Result<Self, PqcTransportError> {
        if is_all_zero_32(&raw) {
            return Err(PqcTransportError::MissingWireGuardPqcPsk {
                peer: "all-zero-psk".to_string(),
            });
        }
        Ok(Self {
            bytes: Zeroizing::new(raw),
        })
    }

    /// Retorna os 32 bytes da PSK pós-quântica.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Comparação em tempo constante entre duas PQ-PSKs.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.bytes, &other.bytes)
    }

    /// Digest público BLAKE3 (hex) para auditoria e telemetria sem expor o segredo.
    #[must_use]
    pub fn audit_digest_hex(&self) -> String {
        hex::encode(blake3::derive_key(
            "ARKHE:OMNINODE:WIREGUARD-PQ-PSK-AUDIT:v1",
            &*self.bytes,
        ))
    }
}

impl fmt::Debug for WireGuardPqcPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardPqcPsk")
            .field("audit_digest", &self.audit_digest_hex())
            .finish()
    }
}

/// Deriva deterministicamente uma [`WireGuardPqcPsk`] de 32 bytes a partir do segredo
/// compartilhado `ML-KEM-1024`, das duas chaves públicas Curve25519 (ordenadas canonicamente
/// para que ambos os pares derivem exatamente a mesma PSK) e de um `context_label` não-vazio.
pub fn derive_wireguard_pq_psk(
    ml_kem_1024_shared_secret: &[u8; ML_KEM_1024_SS_LEN],
    peer_a_pubkey: &[u8; 32],
    peer_b_pubkey: &[u8; 32],
    context_label: &[u8],
) -> Result<WireGuardPqcPsk, PqcTransportError> {
    if is_all_zero_32(ml_kem_1024_shared_secret) {
        return Err(PqcTransportError::MissingWireGuardPqcPsk {
            peer: "ml-kem-1024-zero-secret".to_string(),
        });
    }
    if context_label.is_empty() {
        return Err(PqcTransportError::InvalidConfig(
            "context_label para derivação de WireGuard PQ-PSK não pode ser vazio".to_string(),
        ));
    }
    let (first_pk, second_pk) = if peer_a_pubkey <= peer_b_pubkey {
        (peer_a_pubkey, peer_b_pubkey)
    } else {
        (peer_b_pubkey, peer_a_pubkey)
    };
    let mut material = Zeroizing::new(Vec::with_capacity(
        ML_KEM_1024_SS_LEN + 32 + 32 + context_label.len(),
    ));
    material.extend_from_slice(ml_kem_1024_shared_secret);
    material.extend_from_slice(first_pk);
    material.extend_from_slice(second_pk);
    material.extend_from_slice(context_label);

    let derived = blake3::derive_key(WIREGUARD_PQ_PSK_DOMAIN, &material);
    WireGuardPqcPsk::from_bytes(derived)
}
