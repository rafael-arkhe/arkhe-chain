//! Contrato de custódia externa de chaves privadas ML-DSA-65 para validadores do `hyperspace-node`.
//!
//! Mantém o material secreto de assinatura de blocos DAG isolado do banco SQLite WAL de consenso,
//! permitindo armazenamento em arquivo dedicado (`0600`), injeção via variável de ambiente ou KMS externo.

use arkhe_crypto::{CryptoError, MlDsa65KeyPair, MLDSA65_SECRET_KEY_LEN};
use std::path::{Path, PathBuf};
use thiserror::Error;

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

/// Provedor efêmero em memória exclusivo para execução volátil explícita (`--allow-volatile-state`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EphemeralValidatorKeyProvider;
