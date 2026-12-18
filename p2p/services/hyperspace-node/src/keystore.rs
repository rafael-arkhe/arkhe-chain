//! Custódia externa de chaves privadas ML-DSA-65 para validadores do `hyperspace-node`.
//!
//! Mantém o material secreto de assinatura de blocos DAG isolado do banco SQLite WAL de consenso,
//! permitindo armazenamento em arquivo dedicado (`0600`), injeção via variável de ambiente ou KMS externo.

use arkhe_crypto::{CryptoError, MlDsa65KeyPair, MLDSA65_SECRET_KEY_LEN};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Nome padrão da variável de ambiente para injeção externa da chave privada ML-DSA-65 em hexadecimal.
pub const VALIDATOR_KEY_HEX_ENV: &str = "HYPERSPACE_VALIDATOR_KEY_HEX";

/// Nome padrão da variável de ambiente para caminho dedicado do arquivo de chave privada (`0600`).
pub const VALIDATOR_KEY_PATH_ENV: &str = "HYPERSPACE_VALIDATOR_KEY_PATH";

/// Erros tipados da camada de custódia externa de chaves de validador.
#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("erro de I/O ao acessar keystore do validador: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "tamanho inválido da chave privada ML-DSA-65: esperado {expected} bytes, obtido {actual}"
    )]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("codificação inválida da chave privada do validador: {0}")]
    InvalidKeyEncoding(String),
    #[error("erro criptográfico ao reconstruir chave ML-DSA-65: {0}")]
    Crypto(#[from] CryptoError),
    #[error(
        "permissões inseguras no arquivo de chave privada '{path}' (modo {mode:#o}; exigido 0600)"
    )]
    InsecurePermissions { path: PathBuf, mode: u32 },
    #[error("variável de ambiente obrigatória ausente para chave do validador: {0}")]
    MissingEnvVar(String),
    #[error(
        "chave pública ML-DSA-65 carregada diverge do comitê persistido para o validador '{node_id}'"
    )]
    CommitteeMismatch { node_id: String },
}

/// Contrato de provedor externo para carga/custódia da chave privada ML-DSA-65 do validador.
pub trait ValidatorKeyProvider: Send + Sync {
    /// Carrega a chave privada ML-DSA-65 associada a `node_id` a partir do backend externo
    /// (ou gera e persiste de forma segura quando o backend suportar provisionamento inicial).
    fn load_or_create_validator_key(&self, node_id: &str) -> Result<MlDsa65KeyPair, KeystoreError>;
}

/// Deriva o caminho padrão do arquivo de chave do validador adjacente ao arquivo SQLite de estado.
pub fn default_validator_key_path(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".validator.key");
    PathBuf::from(os)
}

fn keypair_from_raw_slice(raw: &[u8]) -> Result<MlDsa65KeyPair, KeystoreError> {
    if raw.len() != MLDSA65_SECRET_KEY_LEN {
        return Err(KeystoreError::InvalidKeyLength {
            expected: MLDSA65_SECRET_KEY_LEN,
            actual: raw.len(),
        });
    }
    let mut arr = [0u8; MLDSA65_SECRET_KEY_LEN];
    arr.copy_from_slice(raw);
    MlDsa65KeyPair::from_private_bytes(arr).map_err(KeystoreError::Crypto)
}

/// Provedor padrão baseado em arquivo dedicado protegido com permissão `0600`.
#[derive(Clone, Debug)]
pub struct FileValidatorKeyProvider {
    path: PathBuf,
}

impl FileValidatorKeyProvider {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Persiste explicitamente um par de chaves ML-DSA-65 no arquivo protegido (`0600`).
    pub fn save_keypair(&self, keypair: &MlDsa65KeyPair) -> Result<(), KeystoreError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let secret_bytes = keypair.to_private_bytes();
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&self.path)?;
        file.write_all(&secret_bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn verify_existing_permissions(&self) -> Result<(), KeystoreError> {
        #[cfg(unix)]
        {
            let mode = fs::metadata(&self.path)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(KeystoreError::InsecurePermissions {
                    path: self.path.clone(),
                    mode,
                });
            }
        }
        Ok(())
    }
}

impl ValidatorKeyProvider for FileValidatorKeyProvider {
    fn load_or_create_validator_key(
        &self,
        _node_id: &str,
    ) -> Result<MlDsa65KeyPair, KeystoreError> {
        if self.path.exists() {
            self.verify_existing_permissions()?;
            let raw = fs::read(&self.path)?;
            return keypair_from_raw_slice(&raw);
        }

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let keypair = MlDsa65KeyPair::generate();
        let secret_bytes = keypair.to_private_bytes();

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&self.path)?;
        file.write_all(&secret_bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(keypair)
    }
}

/// Provedor de chave injetada por variável de ambiente / KMS externo em hexadecimal.
#[derive(Clone, Debug)]
pub struct EnvValidatorKeyProvider {
    var_name: String,
}

impl EnvValidatorKeyProvider {
    pub fn new(var_name: impl Into<String>) -> Self {
        Self {
            var_name: var_name.into(),
        }
    }

    pub fn var_name(&self) -> &str {
        &self.var_name
    }
}

impl ValidatorKeyProvider for EnvValidatorKeyProvider {
    fn load_or_create_validator_key(
        &self,
        _node_id: &str,
    ) -> Result<MlDsa65KeyPair, KeystoreError> {
        let raw_hex = std::env::var(&self.var_name)
            .map_err(|_| KeystoreError::MissingEnvVar(self.var_name.clone()))?;
        let trimmed = raw_hex.trim();
        if trimmed.is_empty() {
            return Err(KeystoreError::MissingEnvVar(self.var_name.clone()));
        }
        let decoded =
            hex::decode(trimmed).map_err(|e| KeystoreError::InvalidKeyEncoding(e.to_string()))?;
        keypair_from_raw_slice(&decoded)
    }
}

/// Provedor estático em memória para integração com KMS externo ou testes determinísticos.
#[derive(Clone)]
pub struct StaticValidatorKeyProvider {
    private_bytes: [u8; MLDSA65_SECRET_KEY_LEN],
}

impl StaticValidatorKeyProvider {
    pub fn from_keypair(keypair: &MlDsa65KeyPair) -> Self {
        Self {
            private_bytes: keypair.to_private_bytes(),
        }
    }

    pub fn from_private_bytes(private_bytes: [u8; MLDSA65_SECRET_KEY_LEN]) -> Self {
        Self { private_bytes }
    }

    pub fn private_bytes(&self) -> &[u8; MLDSA65_SECRET_KEY_LEN] {
        &self.private_bytes
    }
}

impl ValidatorKeyProvider for StaticValidatorKeyProvider {
    fn load_or_create_validator_key(
        &self,
        _node_id: &str,
    ) -> Result<MlDsa65KeyPair, KeystoreError> {
        MlDsa65KeyPair::from_private_bytes(self.private_bytes).map_err(KeystoreError::Crypto)
    }
}

/// Provedor efêmero em memória exclusivo para execução volátil explícita (`--allow-volatile-state`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EphemeralValidatorKeyProvider;

impl ValidatorKeyProvider for EphemeralValidatorKeyProvider {
    fn load_or_create_validator_key(
        &self,
        _node_id: &str,
    ) -> Result<MlDsa65KeyPair, KeystoreError> {
        Ok(MlDsa65KeyPair::generate())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_key_path(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-keystore-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("validator.key")
    }

    #[test]
    fn test_file_validator_key_provider_creates_0600_and_reloads_identical_identity() {
        let key_path = unique_temp_key_path("roundtrip");
        let provider = FileValidatorKeyProvider::new(&key_path);

        let kp1 = provider
            .load_or_create_validator_key("val-1")
            .expect("criar chave ML-DSA-65");
        #[cfg(unix)]
        {
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "arquivo de chave deve ter permissão 0600");
        }

        let kp2 = provider
            .load_or_create_validator_key("val-1")
            .expect("recarregar chave ML-DSA-65");
        assert_eq!(kp1.public, kp2.public);

        #[cfg(unix)]
        {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = provider
                .load_or_create_validator_key("val-1")
                .err()
                .expect("deve rejeitar arquivo com permissão 0644");
            assert!(matches!(err, KeystoreError::InsecurePermissions { .. }));
        }

        let _ = fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[test]
    fn test_static_validator_key_provider_roundtrip() {
        let kp = MlDsa65KeyPair::generate();
        let provider = StaticValidatorKeyProvider::from_keypair(&kp);
        let loaded = provider
            .load_or_create_validator_key("val-static")
            .expect("carregar chave estática");
        assert_eq!(loaded.public, kp.public);
    }
}
