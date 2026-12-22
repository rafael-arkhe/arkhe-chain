//! Custódia externa de chaves privadas ML-DSA-65 (validador) e Ed25519 (transporte P2P)
//! para o `hyperspace-node`.
//!
//! Mantém o material secreto de assinatura de blocos DAG e transporte P2P isolado do banco
//! SQLite WAL de consenso, permitindo armazenamento em arquivo dedicado (`0600`), injeção via
//! variável de ambiente ou KMS externo.

use arkhe_crypto::{CryptoError, MlDsa65KeyPair, MLDSA65_SECRET_KEY_LEN};
use ed25519_dalek::{SigningKey, SECRET_KEY_LENGTH as ED25519_SECRET_KEY_LEN};
use rand::rngs::OsRng;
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

/// Nome padrão da variável de ambiente para injeção externa da chave privada Ed25519 de transporte em hexadecimal.
pub const TRANSPORT_KEY_HEX_ENV: &str = "HYPERSPACE_TRANSPORT_KEY_HEX";

/// Nome padrão da variável de ambiente para caminho dedicado do arquivo de chave Ed25519 de transporte (`0600`).
pub const TRANSPORT_KEY_PATH_ENV: &str = "HYPERSPACE_TRANSPORT_KEY_PATH";

/// Erros tipados da camada de custódia externa de chaves do nó.
#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("erro de I/O ao acessar keystore do nó: {0}")]
    Io(#[from] std::io::Error),
    #[error("tamanho inválido da chave privada: esperado {expected} bytes, obtido {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
    #[error("codificação inválida da chave privada: {0}")]
    InvalidKeyEncoding(String),
    #[error("erro criptográfico ao reconstruir chave ML-DSA-65: {0}")]
    Crypto(#[from] CryptoError),
    #[error(
        "permissões inseguras no arquivo de chave privada '{path}' (modo {mode:#o}; exigido 0600)"
    )]
    InsecurePermissions { path: PathBuf, mode: u32 },
    #[error("variável de ambiente obrigatória ausente para chave privada: {0}")]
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

/// Contrato de provedor externo para carga/custódia da chave privada Ed25519 de transporte P2P.
pub trait TransportKeyProvider: Send + Sync {
    /// Carrega a chave privada Ed25519 associada a `node_id` a partir do backend externo
    /// (ou gera e persiste com permissão `0600` quando o backend suportar provisionamento inicial).
    fn load_or_create_transport_key(&self, node_id: &str) -> Result<SigningKey, KeystoreError>;
}

/// Deriva o caminho padrão do arquivo de chave Ed25519 de transporte adjacente ao arquivo SQLite de estado.
pub fn default_transport_key_path(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".transport.key");
    PathBuf::from(os)
}

fn signing_key_from_raw_slice(raw: &[u8]) -> Result<SigningKey, KeystoreError> {
    if raw.len() != ED25519_SECRET_KEY_LEN {
        return Err(KeystoreError::InvalidKeyLength {
            expected: ED25519_SECRET_KEY_LEN,
            actual: raw.len(),
        });
    }
    let mut arr = [0u8; ED25519_SECRET_KEY_LEN];
    arr.copy_from_slice(raw);
    Ok(SigningKey::from_bytes(&arr))
}

/// Provedor persistente de chave Ed25519 baseado em arquivo dedicado protegido com permissão `0600`.
#[derive(Clone, Debug)]
pub struct FileTransportKeyProvider {
    path: PathBuf,
}

impl FileTransportKeyProvider {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Persiste explicitamente uma chave privada Ed25519 no arquivo protegido (`0600`).
    pub fn save_signing_key(&self, signing_key: &SigningKey) -> Result<(), KeystoreError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let secret_bytes = signing_key.to_bytes();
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

impl TransportKeyProvider for FileTransportKeyProvider {
    fn load_or_create_transport_key(&self, _node_id: &str) -> Result<SigningKey, KeystoreError> {
        if self.path.exists() {
            self.verify_existing_permissions()?;
            let raw = fs::read(&self.path)?;
            return signing_key_from_raw_slice(&raw);
        }

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let signing_key = SigningKey::generate(&mut OsRng);
        let secret_bytes = signing_key.to_bytes();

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
        Ok(signing_key)
    }
}

/// Provedor de chave Ed25519 de transporte injetada por variável de ambiente / KMS externo em hexadecimal.
#[derive(Clone, Debug)]
pub struct EnvTransportKeyProvider {
    var_name: String,
}

impl EnvTransportKeyProvider {
    pub fn new(var_name: impl Into<String>) -> Self {
        Self {
            var_name: var_name.into(),
        }
    }

    pub fn var_name(&self) -> &str {
        &self.var_name
    }
}

impl TransportKeyProvider for EnvTransportKeyProvider {
    fn load_or_create_transport_key(&self, _node_id: &str) -> Result<SigningKey, KeystoreError> {
        let raw_hex = std::env::var(&self.var_name)
            .map_err(|_| KeystoreError::MissingEnvVar(self.var_name.clone()))?;
        let trimmed = raw_hex.trim();
        if trimmed.is_empty() {
            return Err(KeystoreError::MissingEnvVar(self.var_name.clone()));
        }
        let decoded =
            hex::decode(trimmed).map_err(|e| KeystoreError::InvalidKeyEncoding(e.to_string()))?;
        signing_key_from_raw_slice(&decoded)
    }
}

/// Provedor estático em memória para integração com KMS externo ou testes determinísticos.
#[derive(Clone)]
pub struct StaticTransportKeyProvider {
    secret_bytes: [u8; ED25519_SECRET_KEY_LEN],
}

impl StaticTransportKeyProvider {
    pub fn from_signing_key(signing_key: &SigningKey) -> Self {
        Self {
            secret_bytes: signing_key.to_bytes(),
        }
    }

    pub fn from_secret_bytes(secret_bytes: [u8; ED25519_SECRET_KEY_LEN]) -> Self {
        Self { secret_bytes }
    }

    pub fn secret_bytes(&self) -> &[u8; ED25519_SECRET_KEY_LEN] {
        &self.secret_bytes
    }
}

impl TransportKeyProvider for StaticTransportKeyProvider {
    fn load_or_create_transport_key(&self, _node_id: &str) -> Result<SigningKey, KeystoreError> {
        Ok(SigningKey::from_bytes(&self.secret_bytes))
    }
}

/// Provedor efêmero em memória exclusivo para execução volátil explícita (`--allow-volatile-state`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EphemeralTransportKeyProvider;

impl TransportKeyProvider for EphemeralTransportKeyProvider {
    fn load_or_create_transport_key(&self, _node_id: &str) -> Result<SigningKey, KeystoreError> {
        Ok(SigningKey::generate(&mut OsRng))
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

    #[test]
    fn test_file_transport_key_provider_creates_0600_and_reloads_identical_identity() {
        let key_path = unique_temp_key_path("transport-roundtrip")
            .with_file_name("hyperspace.db.transport.key");
        let provider = FileTransportKeyProvider::new(&key_path);

        let sk1 = provider
            .load_or_create_transport_key("node-1")
            .expect("criar chave Ed25519");
        #[cfg(unix)]
        {
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "arquivo de chave deve ter permissão 0600");
        }

        let sk2 = provider
            .load_or_create_transport_key("node-1")
            .expect("recarregar chave Ed25519");
        assert_eq!(
            sk1.verifying_key().to_bytes(),
            sk2.verifying_key().to_bytes()
        );

        #[cfg(unix)]
        {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
            let err = provider
                .load_or_create_transport_key("node-1")
                .expect_err("deve rejeitar arquivo com permissão 0644");
            assert!(matches!(err, KeystoreError::InsecurePermissions { .. }));
        }

        let _ = fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[test]
    fn test_env_transport_key_provider_loads_valid_hex_and_rejects_invalid() {
        let sk = SigningKey::generate(&mut OsRng);
        let valid_var = "HYPERSPACE_TEST_TRANSPORT_KEY_HEX_VALID";
        std::env::set_var(valid_var, hex::encode(sk.to_bytes()));
        let loaded = EnvTransportKeyProvider::new(valid_var)
            .load_or_create_transport_key("node-env")
            .expect("carregar chave Ed25519 via env");
        assert_eq!(
            loaded.verifying_key().to_bytes(),
            sk.verifying_key().to_bytes()
        );
        std::env::remove_var(valid_var);

        let bad_len_var = "HYPERSPACE_TEST_TRANSPORT_KEY_HEX_BAD_LEN";
        std::env::set_var(bad_len_var, "deadbeef");
        let err = EnvTransportKeyProvider::new(bad_len_var)
            .load_or_create_transport_key("node-env")
            .expect_err("deve rejeitar chave com tamanho inválido");
        assert!(matches!(
            err,
            KeystoreError::InvalidKeyLength {
                expected: 32,
                actual: 4
            }
        ));
        std::env::remove_var(bad_len_var);

        let missing_err = EnvTransportKeyProvider::new("HYPERSPACE_TEST_TRANSPORT_KEY_HEX_MISSING")
            .load_or_create_transport_key("node-env")
            .expect_err("deve rejeitar env ausente");
        assert!(matches!(missing_err, KeystoreError::MissingEnvVar(_)));
    }
}
