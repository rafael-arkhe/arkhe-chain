use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustRoot, MlDsa65KeyPair, ProposalScope, RsiAdmissionCertificate,
    MLDSA65_SECRET_KEY_LEN,
};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Erros fail-closed de custódia local de chaves de assinatura do gateway L4.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeyCustodyError {
    #[error("arquivo de chave de assinatura '{path}' inacessível: {reason}")]
    Inaccessible { path: PathBuf, reason: String },
    #[error("arquivo de chave de assinatura '{path}' não é um arquivo regular")]
    NotRegularFile { path: PathBuf },
    #[error(
        "permissões do arquivo de chave '{path}' ({mode:o}) são excessivamente permissivas (exigido 0600)"
    )]
    PermissivePermissions { path: PathBuf, mode: u32 },
    #[error("material de chave inválido em '{label}': {reason}")]
    InvalidKeyMaterial { label: &'static str, reason: String },
}

/// Abstraction over hardware-backed keystores (HSM/StrongBox/KMS) or isolated secret managers.
///
/// Gateway signing keys must never be loaded from plaintext configuration files.
pub trait GatewayKeyProvider: Send + Sync {
    fn gateway_id(&self) -> &str;
    fn trust_root(&self) -> GatewayTrustRoot;
    /// Verifica se o keystore está inicializado e pronto para assinar certificados.
    fn is_ready(&self) -> bool {
        !self.gateway_id().trim().is_empty()
    }
    #[allow(clippy::too_many_arguments)]
    fn issue_certificate(
        &self,
        proposal_id: Digest32,
        final_accumulator_hash: Digest32,
        delta_bundle_digest: Digest32,
        nostr_event_id: Digest32,
        certified_scope: ProposalScope,
        manifest_digest: Digest32,
        issued_at: u64,
    ) -> Result<RsiAdmissionCertificate, CryptoError>;
}

/// Isolated in-memory keystore holding zeroizing ML-DSA-65 and Ed25519 signing keys.
///
/// In production, replace with a hardware KMS/HSM provider implementing [`GatewayKeyProvider`].
pub struct IsolatedGatewayKeystore {
    gateway_id: String,
    pqc_key: MlDsa65KeyPair,
    ed_key: SigningKey,
}

impl IsolatedGatewayKeystore {
    /// Generates a fresh ephemeral hybrid keypair from the OS CSPRNG.
    pub fn generate(gateway_id: impl Into<String>) -> Self {
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        Self {
            gateway_id: gateway_id.into(),
            pqc_key,
            ed_key,
        }
    }

    /// Constructs a keystore from already-isolated key material retrieved from a secret manager.
    pub fn from_isolated_keys(
        gateway_id: impl Into<String>,
        pqc_key: MlDsa65KeyPair,
        ed_key: SigningKey,
    ) -> Self {
        Self {
            gateway_id: gateway_id.into(),
            pqc_key,
            ed_key,
        }
    }

    /// Carrega as chaves híbridas Ed25519 e ML-DSA-65 a partir de arquivos locais
    /// provisionados pelo operador com permissão estrita `0600` (`mode & 0o077 == 0`).
    /// Aceita arquivo ML-DSA-65 em formato `sk` (`MLDSA65_SECRET_KEY_LEN` bytes) ou
    /// `pk || sk` (`MLDSA65_PUBLIC_KEY_LEN + MLDSA65_SECRET_KEY_LEN` bytes) em hexadecimal.
    pub fn from_key_files(
        gateway_id: impl Into<String>,
        ed25519_key_path: &Path,
        mldsa65_key_path: &Path,
    ) -> Result<Self, KeyCustodyError> {
        let ed_raw = read_custodied_key_file(ed25519_key_path)?;
        let ed_bytes =
            hex::decode(ed_raw.trim()).map_err(|e| KeyCustodyError::InvalidKeyMaterial {
                label: "ed25519",
                reason: format!("hex inválido: {e}"),
            })?;
        let ed_seed: [u8; 32] =
            ed_bytes
                .try_into()
                .map_err(|v: Vec<u8>| KeyCustodyError::InvalidKeyMaterial {
                    label: "ed25519",
                    reason: format!("esperado 32 bytes (64 hex), obtido {} bytes", v.len()),
                })?;
        let ed_key = SigningKey::from_bytes(&ed_seed);

        let pqc_raw = read_custodied_key_file(mldsa65_key_path)?;
        let pqc_bytes =
            hex::decode(pqc_raw.trim()).map_err(|e| KeyCustodyError::InvalidKeyMaterial {
                label: "ml-dsa-65",
                reason: format!("hex inválido: {e}"),
            })?;
        let combined_len = arkhe_crypto::MLDSA65_PUBLIC_KEY_LEN + MLDSA65_SECRET_KEY_LEN;
        let pqc_key = if pqc_bytes.len() == MLDSA65_SECRET_KEY_LEN {
            let pqc_sk: [u8; MLDSA65_SECRET_KEY_LEN] = pqc_bytes
                .try_into()
                .expect("comprimento já validado como MLDSA65_SECRET_KEY_LEN");
            MlDsa65KeyPair::from_private_bytes(pqc_sk).map_err(|e| {
                KeyCustodyError::InvalidKeyMaterial {
                    label: "ml-dsa-65",
                    reason: e.to_string(),
                }
            })?
        } else if pqc_bytes.len() == combined_len {
            let (pk_bytes, sk_bytes) = pqc_bytes.split_at(arkhe_crypto::MLDSA65_PUBLIC_KEY_LEN);
            MlDsa65KeyPair::from_bytes(pk_bytes, sk_bytes).map_err(|e| {
                KeyCustodyError::InvalidKeyMaterial {
                    label: "ml-dsa-65",
                    reason: e.to_string(),
                }
            })?
        } else {
            return Err(KeyCustodyError::InvalidKeyMaterial {
                label: "ml-dsa-65",
                reason: format!(
                    "esperado {MLDSA65_SECRET_KEY_LEN} ou {combined_len} bytes, obtido {} bytes",
                    pqc_bytes.len()
                ),
            });
        };

        Ok(Self::from_isolated_keys(gateway_id, pqc_key, ed_key))
    }

    /// Carrega as chaves híbridas Ed25519 e ML-DSA-65 a partir de arquivos locais `0600` (fail-closed).
    pub fn load_from_files(
        gateway_id: impl Into<String>,
        ed25519_key_path: &std::path::Path,
        pqc_key_path: &std::path::Path,
    ) -> Result<Self, String> {
        Self::from_key_files(gateway_id, ed25519_key_path, pqc_key_path).map_err(|e| e.to_string())
    }
}

/// Valida custódia fail-closed (`0600` e arquivo regular) e lê o conteúdo textual de um arquivo de chave.
pub fn read_custodied_key_file(path: &Path) -> Result<String, KeyCustodyError> {
    let meta = std::fs::metadata(path).map_err(|e| KeyCustodyError::Inaccessible {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(KeyCustodyError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyCustodyError::PermissivePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    std::fs::read_to_string(path).map_err(|e| KeyCustodyError::Inaccessible {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })
}

impl GatewayKeyProvider for IsolatedGatewayKeystore {
    fn gateway_id(&self) -> &str {
        &self.gateway_id
    }

    fn trust_root(&self) -> GatewayTrustRoot {
        GatewayTrustRoot {
            gateway_id: self.gateway_id.clone(),
            pqc_pubkey: self.pqc_key.public.clone(),
            ed25519_pubkey: self.ed_key.verifying_key().to_bytes(),
        }
    }

    fn issue_certificate(
        &self,
        proposal_id: Digest32,
        final_accumulator_hash: Digest32,
        delta_bundle_digest: Digest32,
        nostr_event_id: Digest32,
        certified_scope: ProposalScope,
        manifest_digest: Digest32,
        issued_at: u64,
    ) -> Result<RsiAdmissionCertificate, CryptoError> {
        RsiAdmissionCertificate::issue(
            proposal_id,
            final_accumulator_hash,
            delta_bundle_digest,
            nostr_event_id,
            certified_scope,
            manifest_digest,
            issued_at,
            self.gateway_id.clone(),
            &self.pqc_key,
            &self.ed_key,
        )
    }
}
