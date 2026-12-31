use arkhe_afir::verifier::AfirReplaySnapshot;
use arkhe_core::{to_canonical_cbor, Digest32};
use arkhe_omninode_client::CidV1;
use arkhe_p2p::{
    p4_storage::{
        DealVerdict, EncryptedStorageEnvelope, FilecoinDealProof, FilecoinDealQuery,
        IpfsPinningClient, KuboIpfsClient, P4StorageError, PinReceipt, DEFAULT_MAX_STORAGE_BYTES,
        XCHACHA20_KEY_BYTES,
    },
    EncryptedChunkCodec, EndpointPolicy, XChaCha20Poly1305ChunkCodec,
};
use arkhe_p2p_guard::{
    InMemoryQuarantineStore, QuarantineError, QuarantineRecord, QuarantineStore, ViolationKind,
};
use arkhe_spice::{InferenceChain, InferenceStepNode};
use async_trait::async_trait;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;

/// Variável de ambiente com a URL da API HTTP do nó IPFS Kubo para pinning cifrado P4.
pub const OMNINODE_IPFS_API_URL_ENV: &str = "OMNINODE_IPFS_API_URL";

/// Variável de ambiente com a URL JSON-RPC do nó Lotus/Boost para verificação de deals Filecoin.
pub const OMNINODE_LOTUS_RPC_URL_ENV: &str = "OMNINODE_LOTUS_RPC_URL";

/// Variável de ambiente opcional com token Bearer para autenticação no endpoint Lotus/Boost.
pub const OMNINODE_LOTUS_BEARER_TOKEN_ENV: &str = "OMNINODE_LOTUS_BEARER_TOKEN";

/// Variável de ambiente opcional que permite HTTP em loopback (`127.0.0.1` / `::1`) para
/// endpoints Kubo/Lotus em testes ou ambientes locais controlados (padrão `false`, fail-closed).
pub const OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV: &str = "OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK";

/// Alias legado de compatibilidade para [`OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV`].
///
/// Aceito apenas quando `OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK` não está definido ou possui o
/// mesmo valor booleano; valores divergentes falham fechado (`FAIL_CLOSED`).
pub const OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV: &str =
    "OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK";

/// Variável de ambiente opcional que define o limite máximo de payload cifrado em bytes.
pub const OMNINODE_P4_MAX_STORAGE_BYTES_ENV: &str = "OMNINODE_P4_MAX_STORAGE_BYTES";

/// Alias legado de compatibilidade para [`OMNINODE_P4_MAX_STORAGE_BYTES_ENV`].
///
/// Aceito apenas quando `OMNINODE_P4_MAX_STORAGE_BYTES` não está definido ou possui o mesmo
/// limite em bytes; valores divergentes falham fechado (`FAIL_CLOSED`).
pub const OMNINODE_IPFS_MAX_BYTES_ENV: &str = "OMNINODE_IPFS_MAX_BYTES";

/// Contrato único de configuração do backend P4 distribuído (IPFS Kubo + verificador de deals
/// Filecoin Lotus/Boost) acoplado ao daemon `omninode`.
///
/// Quando `ipfs_api_url` está ausente, o daemon opera apenas com armazenamento P4 local SQLite WAL.
/// Quando configurado, substitui o armazenamento exclusivamente local por pinning real em IPFS Kubo
/// e verificação *fail-closed* de deals Filecoin via Lotus/Boost JSON-RPC.
///
/// Variáveis de ambiente aceitas:
/// - `OMNINODE_IPFS_API_URL` (obrigatória para ativar backend distribuído)
/// - `OMNINODE_LOTUS_RPC_URL` (opcional; exige `OMNINODE_IPFS_API_URL`)
/// - `OMNINODE_LOTUS_BEARER_TOKEN` (opcional)
/// - `OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK` (canônica; alias compatível `OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK`, rejeita divergência)
/// - `OMNINODE_P4_MAX_STORAGE_BYTES` (canônica; alias compatível `OMNINODE_IPFS_MAX_BYTES`, rejeita divergência)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P4DistributedConfig {
    /// URL base da API HTTP do nó IPFS Kubo (ex.: `https://kubo.internal:5001`).
    pub ipfs_api_url: Option<String>,
    /// URL JSON-RPC do nó Lotus/Boost (ex.: `https://lotus.internal:1234/rpc/v0`).
    pub lotus_rpc_url: Option<String>,
    /// Token Bearer opcional para chamadas autenticadas ao endpoint Lotus/Boost.
    pub lotus_bearer_token: Option<String>,
    /// Limite máximo de bytes por chunk cifrado aceito no backend distribuído.
    pub max_storage_bytes: usize,
    /// Permite HTTP em claro exclusivamente para endereços loopback (`127.0.0.1` / `::1`).
    /// Padrão *fail-closed*: `false`.
    pub allow_cleartext_loopback: bool,
}

impl Default for P4DistributedConfig {
    fn default() -> Self {
        Self {
            ipfs_api_url: None,
            lotus_rpc_url: None,
            lotus_bearer_token: None,
            max_storage_bytes: DEFAULT_MAX_STORAGE_BYTES,
            allow_cleartext_loopback: false,
        }
    }
}

impl P4DistributedConfig {
    /// Carrega a configuração do backend P4 distribuído a partir das variáveis de ambiente
    /// do daemon `omninode` em modo *fail-closed*.
    pub fn from_env() -> Result<Self, String> {
        Self::from_env_with_lookup(|var_name| match std::env::var(var_name) {
            Ok(raw) => Ok(Some(raw)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(format!("{var_name} contém bytes UTF-8 inválidos"))
            }
        })
    }

    /// Variante determinística de [`Self::from_env`] com função de leitura de ambiente injetável.
    pub fn from_env_with_lookup<F>(lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Result<Option<String>, String>,
    {
        let ipfs_api_url = read_optional_env_with_lookup(&lookup, OMNINODE_IPFS_API_URL_ENV)?;
        let lotus_rpc_url = read_optional_env_with_lookup(&lookup, OMNINODE_LOTUS_RPC_URL_ENV)?;
        let lotus_bearer_token =
            read_optional_env_with_lookup(&lookup, OMNINODE_LOTUS_BEARER_TOKEN_ENV)?;

        let canonical_loopback =
            parse_optional_env_bool_with_lookup(&lookup, OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV)?;
        let legacy_loopback = parse_optional_env_bool_with_lookup(
            &lookup,
            OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV,
        )?;
        let allow_cleartext_loopback = match (canonical_loopback, legacy_loopback) {
            (Some(canonical), Some(legacy)) if canonical != legacy => {
                return Err(format!(
                    "FAIL_CLOSED: divergência entre {OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV}={canonical} e alias legado {OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV}={legacy}"
                ));
            }
            (Some(val), _) | (None, Some(val)) => val,
            (None, None) => false,
        };

        let canonical_max_bytes =
            parse_optional_env_usize_with_lookup(&lookup, OMNINODE_P4_MAX_STORAGE_BYTES_ENV)?;
        let legacy_max_bytes =
            parse_optional_env_usize_with_lookup(&lookup, OMNINODE_IPFS_MAX_BYTES_ENV)?;
        let max_storage_bytes = match (canonical_max_bytes, legacy_max_bytes) {
            (Some(canonical), Some(legacy)) if canonical != legacy => {
                return Err(format!(
                    "FAIL_CLOSED: divergência entre {OMNINODE_P4_MAX_STORAGE_BYTES_ENV}={canonical} e alias legado {OMNINODE_IPFS_MAX_BYTES_ENV}={legacy}"
                ));
            }
            (Some(val), _) | (None, Some(val)) => val,
            (None, None) => DEFAULT_MAX_STORAGE_BYTES,
        };

        let cfg = Self {
            ipfs_api_url,
            lotus_rpc_url,
            lotus_bearer_token,
            max_storage_bytes,
            allow_cleartext_loopback,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Valida invariantes *fail-closed* de configuração antes de instanciar clientes HTTP.
    pub fn validate(&self) -> Result<(), String> {
        if self.lotus_rpc_url.is_some() && self.ipfs_api_url.is_none() {
            return Err(format!(
                "FAIL_CLOSED: {OMNINODE_LOTUS_RPC_URL_ENV} exige {OMNINODE_IPFS_API_URL_ENV} configurado"
            ));
        }
        if self.max_storage_bytes == 0 || self.max_storage_bytes > DEFAULT_MAX_STORAGE_BYTES {
            return Err(format!(
                "FAIL_CLOSED: max_storage_bytes inválido ({}); esperado entre 1 e {DEFAULT_MAX_STORAGE_BYTES}",
                self.max_storage_bytes
            ));
        }
        Ok(())
    }

    /// Retorna `true` quando o backend P4 distribuído (IPFS Kubo) está habilitado.
    #[must_use]
    pub fn is_distributed_enabled(&self) -> bool {
        self.ipfs_api_url.is_some()
    }

    /// Retorna `true` quando o verificador Filecoin Lotus/Boost está configurado.
    #[must_use]
    pub fn is_lotus_enabled(&self) -> bool {
        self.lotus_rpc_url.is_some()
    }
}

fn read_optional_env_with_lookup<F>(lookup: &F, var_name: &str) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    match lookup(var_name)? {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        None => Ok(None),
    }
}

fn parse_optional_env_bool_with_lookup<F>(
    lookup: &F,
    var_name: &str,
) -> Result<Option<bool>, String>
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    let Some(raw) = lookup(var_name)? else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "false" | "0" => Ok(Some(false)),
        "true" | "1" => Ok(Some(true)),
        other => Err(format!(
            "{var_name} inválido ('{other}'): use true/false ou 1/0"
        )),
    }
}

fn parse_optional_env_usize_with_lookup<F>(
    lookup: &F,
    var_name: &str,
) -> Result<Option<usize>, String>
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    let Some(raw) = lookup(var_name)? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<usize>()
        .map_err(|err| format!("{var_name} inválido ('{trimmed}'): {err}"))?;
    Ok(Some(parsed))
}

/// Porta assíncrona do backend P4 distribuído do `omninode` para pinning IPFS cifrado
/// e verificação *fail-closed* de provas de deal Filecoin (`I-07`, `I-08`, `P2P-AC16..AC18`).
#[async_trait]
pub trait DistributedP4Backend: Send + Sync {
    /// Valida *fail-closed* o envelope/ciphertext e realiza upload + pinning no IPFS Kubo.
    async fn pin_ciphertext(
        &self,
        envelope: &EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<PinReceipt, P4StorageError>;

    /// Recupera o ciphertext pelo CID do envelope no IPFS Kubo e valida o digest `BLAKE3-256`.
    async fn fetch_verified_ciphertext(
        &self,
        envelope: &EncryptedStorageEnvelope,
    ) -> Result<Vec<u8>, P4StorageError>;

    /// Verifica uma prova de deal Filecoin via Lotus/Boost JSON-RPC e inclusão Merkle.
    /// Deve falhar fechado com `P4StorageError::UnverifiedDealProof` (`Hold` ou `Reject`)
    /// sempre que a prova estiver ausente, pendente ou o deal tiver sido punido (*slashed*).
    async fn verify_deal(
        &self,
        envelope: &EncryptedStorageEnvelope,
        query: &FilecoinDealQuery,
    ) -> Result<FilecoinDealProof, P4StorageError>;

    /// Indica honestamente se o verificador Filecoin (Lotus/Boost) está configurado neste backend.
    fn is_lotus_configured(&self) -> bool {
        false
    }
}

/// Alias de compatibilidade para erros de armazenamento local de chunks do OmniNode.
pub type StorageError = ChunkStorageError;

/// Modo de imposição criptográfica P4 (`XChaCha20-Poly1305` + `BLAKE3-256`) no armazenamento
/// local de chunks do OmniNode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P4StorageMode {
    /// Modo padrão *fail-closed*: toda escrita e leitura de chunk exige envelope AEAD
    /// `XChaCha20-Poly1305` válido e integridade `BLAKE3-256`.
    #[default]
    StrictAead,
    /// Opt-out explícito auditável (`--allow-unencrypted-chunks`) destinado exclusivamente
    /// a janelas de migração de bancos SQLite legados; sinalizado em `/healthz`.
    LegacyUnencryptedOptOut,
}

impl P4StorageMode {
    /// Retorna `true` quando o armazenamento opera em modo P4 AEAD estrito (`StrictAead`).
    #[must_use]
    pub const fn is_strict_aead(self) -> bool {
        matches!(self, Self::StrictAead)
    }
}

const BUSY_TIMEOUT_MS: u64 = 5_000;
const ROUTER_STATE_SCHEMA_VERSION: i64 = 1;

/// Limite padrão de leituras assíncronas simultâneas no armazenamento de chunks.
pub const DEFAULT_MAX_CONCURRENT_READS: usize = 32;

/// Limite padrão de verificações de saúde assíncronas simultâneas no armazenamento de chunks.
pub const DEFAULT_MAX_CONCURRENT_HEALTH_CHECKS: usize = 8;

/// Tempo limite padrão para leituras assíncronas de chunks.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_millis(BUSY_TIMEOUT_MS);

/// Tempo limite padrão para verificações assíncronas de saúde do armazenamento de chunks.
pub const DEFAULT_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_millis(1_000);

/// Configuração explícita de pinning remoto IPFS Kubo acoplado ao [`ChunkStorage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpfsPinningConfig {
    /// URL base da API RPC do IPFS Kubo (ex.: `https://ipfs.internal:5001`).
    pub api_url: String,
    /// Permite HTTP em claro somente em loopback (`127.0.0.1` / `::1`) para testes locais.
    pub allow_cleartext_loopback: bool,
    /// Limite máximo de bytes por payload cifrado no transporte Kubo.
    pub max_bytes: usize,
}

impl IpfsPinningConfig {
    /// Cria uma configuração Kubo *fail-closed* (HTTPS obrigatório e limite padrão de 16 MiB).
    pub fn new(api_url: impl Into<String>) -> Self {
        Self {
            api_url: api_url.into(),
            allow_cleartext_loopback: false,
            max_bytes: DEFAULT_MAX_STORAGE_BYTES,
        }
    }

    /// Configura permissão explícita de HTTP em claro apenas em loopback.
    #[must_use]
    pub const fn with_allow_cleartext_loopback(mut self, allow: bool) -> Self {
        self.allow_cleartext_loopback = allow;
        self
    }

    /// Configura o limite máximo de bytes por ciphertext no transporte Kubo.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Constrói a [`EndpointPolicy`] correspondente a esta configuração.
    #[must_use]
    pub const fn endpoint_policy(&self) -> EndpointPolicy {
        EndpointPolicy {
            allow_cleartext_loopback: self.allow_cleartext_loopback,
        }
    }

    /// Valida a política de endpoint e constrói o [`KuboIpfsClient`] endurecido.
    pub fn build_client(&self) -> Result<KuboIpfsClient, ChunkStorageError> {
        KuboIpfsClient::new(&self.api_url, self.endpoint_policy(), self.max_bytes)
            .map_err(|err| ChunkStorageError::IpfsPinning(err.to_string()))
    }

    /// Carrega a configuração opcional de pinning Kubo a partir das variáveis de ambiente.
    ///
    /// Retorna `Ok(None)` quando `OMNINODE_IPFS_API_URL` não está definida ou está vazia.
    /// Falha de forma fechada (`Err`) diante de qualquer valor malformado.
    pub fn from_env() -> Result<Option<Self>, ChunkStorageError> {
        let api_url = match std::env::var(OMNINODE_IPFS_API_URL_ENV) {
            Ok(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    return Ok(None);
                }
                trimmed
            }
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(ChunkStorageError::IpfsPinning(format!(
                    "{OMNINODE_IPFS_API_URL_ENV} contém bytes UTF-8 inválidos"
                )));
            }
        };

        let allow_cleartext_loopback =
            match parse_optional_bool_env(OMNINODE_IPFS_ALLOW_CLEARTEXT_LOOPBACK_ENV)? {
                Some(val) => val,
                None => parse_optional_bool_env(OMNINODE_P4_ALLOW_CLEARTEXT_LOOPBACK_ENV)?
                    .unwrap_or(false),
            };

        let max_bytes = match parse_optional_max_bytes_env(OMNINODE_IPFS_MAX_BYTES_ENV)? {
            Some(val) => val,
            None => parse_optional_max_bytes_env(OMNINODE_P4_MAX_STORAGE_BYTES_ENV)?
                .unwrap_or(DEFAULT_MAX_STORAGE_BYTES),
        };

        Ok(Some(Self {
            api_url,
            allow_cleartext_loopback,
            max_bytes,
        }))
    }
}

fn parse_optional_bool_env(var_name: &str) -> Result<Option<bool>, ChunkStorageError> {
    match std::env::var(var_name) {
        Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "false" | "0" => Ok(Some(false)),
            "true" | "1" => Ok(Some(true)),
            other => Err(ChunkStorageError::IpfsPinning(format!(
                "{var_name} inválido ('{other}'): use true/false ou 1/0"
            ))),
        },
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ChunkStorageError::IpfsPinning(format!(
            "{var_name} contém bytes UTF-8 inválidos"
        ))),
    }
}

fn parse_optional_max_bytes_env(var_name: &str) -> Result<Option<usize>, ChunkStorageError> {
    match std::env::var(var_name) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                let parsed: usize = trimmed.parse().map_err(|err| {
                    ChunkStorageError::IpfsPinning(format!(
                        "{var_name} inválido ('{trimmed}'): {err}"
                    ))
                })?;
                if parsed == 0 || parsed > DEFAULT_MAX_STORAGE_BYTES {
                    return Err(ChunkStorageError::IpfsPinning(format!(
                        "{var_name} fora do intervalo permitido (1..={DEFAULT_MAX_STORAGE_BYTES}): {parsed}"
                    )));
                }
                Ok(Some(parsed))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(ChunkStorageError::IpfsPinning(format!(
            "{var_name} contém bytes UTF-8 inválidos"
        ))),
    }
}

/// Resultado verificado de escrita e pinning cifrado no IPFS Kubo com digest `SHA-256` do ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpfsPinResult {
    pub receipt: PinReceipt,
    pub ciphertext_sha256: [u8; 32],
}

/// Erros tipados do armazenamento durável de chunks do OmniNode.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChunkStorageError {
    #[error("armazenamento de chunks indisponível: lock envenenado")]
    LockPoisoned,
    #[error("tempo limite excedido ao acessar armazenamento de chunks")]
    Timeout,
    #[error("falha de persistência SQLite WAL no armazenamento de chunks: {0}")]
    Persistence(String),
    #[error("FAIL_CLOSED: chunk P4 rejeitado na validação de envelope AEAD/digest: {0}")]
    EncryptedChunkRejected(String),
    #[error("FAIL_CLOSED: falha no cliente IPFS Kubo: {0}")]
    IpfsPinning(String),
    #[error("FAIL_CLOSED: divergência de digest SHA-256 do ciphertext IPFS (esperado {expected}, obtido {actual})")]
    IpfsDigestMismatch { expected: String, actual: String },
}

/// Par `(chain_cbor, replay_cbor)` serializado em CBOR canônico no SQLite WAL.
pub type PersistedRouterStateBytes = (Vec<u8>, Vec<u8>);

/// Registro incremental de um passo da `InferenceChain` persistido em `omninode_chain_steps`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedStepRecord {
    pub step_index: u64,
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
    pub step_hash: [u8; 32],
}

impl PersistedStepRecord {
    /// Constrói um [`PersistedStepRecord`] a partir de um [`InferenceStepNode`].
    pub fn from_step_node(node: &InferenceStepNode) -> Self {
        Self {
            step_index: node.step_index(),
            input_digest: *node.input_digest().as_bytes(),
            output_digest: *node.output_digest().as_bytes(),
            step_hash: *node.step_hash().as_bytes(),
        }
    }
}

/// Registro incremental de nonce visto do `AfirReplayGuard` persistido em `omninode_replay_nonces`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedReplayNonce {
    pub session_id: String,
    pub nonce: [u8; 16],
}

/// Estado incremental carregado das tabelas append-only `omninode_chain_steps` e `omninode_replay_nonces`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedIncrementalRouterState {
    pub steps: Vec<PersistedStepRecord>,
    pub replay_nonces: Vec<PersistedReplayNonce>,
}

/// Contrato de persistência de chunks endereçados por CIDv1 e do estado durável do roteador.
pub trait ChunkStore: Send + Sync {
    fn put_chunk(&self, cid: &str, data: &[u8]) -> Result<(), ChunkStorageError>;
    fn get_chunk(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError>;
    fn health_check(&self) -> Result<(), ChunkStorageError>;

    /// Valida e persiste um chunk cifrado P4 (`EncryptedStorageEnvelope` + `ciphertext`)
    /// usando o [`EncryptedChunkCodec`] canônico (`I-07` / `I-08`).
    fn put_encrypted_chunk(
        &self,
        cid: &str,
        envelope: &EncryptedStorageEnvelope,
        ciphertext: &[u8],
        codec: &dyn EncryptedChunkCodec,
    ) -> Result<(), ChunkStorageError> {
        let encoded = codec
            .encode_encrypted_chunk(envelope, ciphertext)
            .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        self.put_chunk(cid, &encoded)
    }

    /// Lê e valida *fail-closed* um chunk cifrado P4 persistido, rejeitando texto claro
    /// ou divergência de digest `BLAKE3-256`.
    fn get_encrypted_chunk(
        &self,
        cid: &str,
        codec: &dyn EncryptedChunkCodec,
    ) -> Result<Option<(EncryptedStorageEnvelope, Vec<u8>)>, ChunkStorageError> {
        let Some(raw) = self.get_chunk(cid)? else {
            return Ok(None);
        };
        let decoded = codec
            .decode_and_validate_chunk(&raw)
            .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        Ok(Some(decoded))
    }

    /// Carrega atomicamente `(chain_cbor, replay_cbor)` persistidos para o roteador.
    /// Implementações que não suportam estado do roteador falham de forma fechada.
    fn load_router_state(&self) -> Result<Option<PersistedRouterStateBytes>, ChunkStorageError> {
        Err(ChunkStorageError::Persistence(
            "backend ChunkStore não implementa load_router_state".to_string(),
        ))
    }

    /// Persiste atomicamente `(chain_cbor, replay_cbor)` do roteador sob transação durável.
    /// Implementações que não suportam estado do roteador falham de forma fechada.
    fn save_router_state(
        &self,
        _chain_cbor: &[u8],
        _replay_cbor: &[u8],
    ) -> Result<(), ChunkStorageError> {
        Err(ChunkStorageError::Persistence(
            "backend ChunkStore não implementa save_router_state".to_string(),
        ))
    }

    /// Persiste incrementalmente um único passo da `InferenceChain` e, opcionalmente, o nonce
    /// AFiR associado em transação durável `O(log N)` (append-only).
    /// Implementações que não suportam persistência incremental falham de forma fechada.
    fn append_router_step(
        &self,
        _step: &PersistedStepRecord,
        _nonce: Option<&PersistedReplayNonce>,
    ) -> Result<(), ChunkStorageError> {
        Err(ChunkStorageError::Persistence(
            "backend ChunkStore não implementa append_router_step".to_string(),
        ))
    }

    /// Carrega todos os passos e nonces persistidos nas tabelas incrementais na inicialização.
    fn load_incremental_router_state(
        &self,
    ) -> Result<Option<PersistedIncrementalRouterState>, ChunkStorageError> {
        Err(ChunkStorageError::Persistence(
            "backend ChunkStore não implementa load_incremental_router_state".to_string(),
        ))
    }

    /// Lê apenas a linha legada em `omninode_router_state` para migração única no boot.
    fn load_legacy_router_state(
        &self,
    ) -> Result<Option<PersistedRouterStateBytes>, ChunkStorageError> {
        Err(ChunkStorageError::Persistence(
            "backend ChunkStore não implementa load_legacy_router_state".to_string(),
        ))
    }

    /// Migra atomicamente passos e nonces validados do formato legado para as tabelas
    /// incrementais e remove a linha legada em `omninode_router_state`.
    fn migrate_legacy_router_state(
        &self,
        _steps: &[PersistedStepRecord],
        _nonces: &[PersistedReplayNonce],
    ) -> Result<(), ChunkStorageError> {
        Err(ChunkStorageError::Persistence(
            "backend ChunkStore não implementa migrate_legacy_router_state".to_string(),
        ))
    }
}

/// Implementação SQLite WAL durável de [`ChunkStore`] usando `PRAGMA journal_mode = WAL`,
/// `PRAGMA synchronous = FULL`, transações `BEGIN IMMEDIATE` e conexões somente-leitura
/// dedicadas para leituras e sondas de saúde sem contenção com o escritor.
pub struct SqliteChunkStore {
    path: Option<PathBuf>,
    conn: Mutex<Connection>,
    read_conn: Option<Mutex<Connection>>,
    health_conn: Option<Mutex<Connection>>,
    encrypted_codec: Option<Arc<dyn EncryptedChunkCodec>>,
}

impl SqliteChunkStore {
    /// Abre (ou cria) o banco SQLite WAL de chunks em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ChunkStorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path))
    }

    /// Abre o banco SQLite WAL em modo P4 estrito, exigindo validação de envelope AEAD
    /// e digest `BLAKE3-256` em toda escrita (`put_chunk`) e leitura (`get_chunk`).
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        codec: Arc<dyn EncryptedChunkCodec>,
    ) -> Result<Self, ChunkStorageError> {
        Ok(Self::open(path)?.with_encrypted_codec(codec))
    }

    /// Cria um banco SQLite em memória (para testes unitários efêmeros).
    pub fn in_memory() -> Result<Self, ChunkStorageError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None)
    }

    /// Cria um banco SQLite em memória em modo P4 estrito com validação AEAD obrigatória.
    pub fn in_memory_encrypted(
        codec: Arc<dyn EncryptedChunkCodec>,
    ) -> Result<Self, ChunkStorageError> {
        Ok(Self::in_memory()?.with_encrypted_codec(codec))
    }

    /// Configura um [`EncryptedChunkCodec`] obrigatório para validar todo chunk gravado ou lido.
    pub fn with_encrypted_codec(mut self, codec: Arc<dyn EncryptedChunkCodec>) -> Self {
        self.encrypted_codec = Some(codec);
        self
    }

    fn open_read_only_connection(path: &Path) -> Result<Connection, ChunkStorageError> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(conn)
    }

    fn configure_and_init(
        conn: Connection,
        path: Option<PathBuf>,
    ) -> Result<Self, ChunkStorageError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            ",
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS omninode_chunks (
                cid TEXT PRIMARY KEY,
                data BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS omninode_router_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                version INTEGER NOT NULL,
                chain_cbor BLOB NOT NULL,
                replay_cbor BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS omninode_chain_steps (
                step_index INTEGER PRIMARY KEY,
                input_digest BLOB NOT NULL CHECK (length(input_digest) = 32),
                output_digest BLOB NOT NULL CHECK (length(output_digest) = 32),
                step_hash BLOB NOT NULL CHECK (length(step_hash) = 32)
            );
            CREATE TABLE IF NOT EXISTS omninode_replay_nonces (
                session_id TEXT NOT NULL,
                nonce BLOB NOT NULL CHECK (length(nonce) = 16),
                PRIMARY KEY (session_id, nonce)
            );
            CREATE TABLE IF NOT EXISTS omninode_peer_quarantine (
                peer_id TEXT PRIMARY KEY,
                violations INTEGER NOT NULL,
                strike_count INTEGER NOT NULL,
                banned_until_unix_secs INTEGER NOT NULL,
                last_violation_unix_secs INTEGER NOT NULL,
                last_reason TEXT NOT NULL,
                updated_at_unix_secs INTEGER NOT NULL
            );
            ",
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        let (read_conn, health_conn) = if let Some(ref db_path) = path {
            (
                Some(Mutex::new(Self::open_read_only_connection(db_path)?)),
                Some(Mutex::new(Self::open_read_only_connection(db_path)?)),
            )
        } else {
            (None, None)
        };

        Ok(Self {
            path,
            conn: Mutex::new(conn),
            read_conn,
            health_conn,
            encrypted_codec: None,
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

impl ChunkStore for SqliteChunkStore {
    fn put_chunk(&self, cid: &str, data: &[u8]) -> Result<(), ChunkStorageError> {
        if let Some(codec) = &self.encrypted_codec {
            codec
                .decode_and_validate_chunk(data)
                .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO omninode_chunks (cid, data) VALUES (?1, ?2)",
            params![cid, data],
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn get_chunk(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let conn_mutex = self.read_conn.as_ref().unwrap_or(&self.conn);
        let conn = conn_mutex
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let result = conn
            .query_row(
                "SELECT data FROM omninode_chunks WHERE cid = ?1",
                params![cid],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        if let (Some(codec), Some(bytes)) = (&self.encrypted_codec, result.as_ref()) {
            codec
                .decode_and_validate_chunk(bytes)
                .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        }
        Ok(result)
    }

    fn health_check(&self) -> Result<(), ChunkStorageError> {
        if self.conn.is_poisoned() {
            return Err(ChunkStorageError::LockPoisoned);
        }
        let conn_mutex = self.health_conn.as_ref().unwrap_or(&self.conn);
        let conn = conn_mutex
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let _: i64 = conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn load_router_state(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>, ChunkStorageError> {
        if let Some(legacy) = self.load_legacy_router_state()? {
            return Ok(Some(legacy));
        }

        let Some(inc) = self.load_incremental_router_state()? else {
            return Ok(None);
        };

        let steps = inc
            .steps
            .into_iter()
            .map(|record| {
                InferenceStepNode::from_parts(
                    record.step_index,
                    Digest32(record.input_digest),
                    Digest32(record.output_digest),
                    Digest32(record.step_hash),
                )
            })
            .collect();
        let chain = InferenceChain::from_steps_unverified(steps);

        let mut sessions: HashMap<String, Vec<[u8; 16]>> = HashMap::new();
        for entry in inc.replay_nonces {
            sessions
                .entry(entry.session_id)
                .or_default()
                .push(entry.nonce);
        }
        let replay_snapshot = AfirReplaySnapshot { sessions };

        let chain_cbor = to_canonical_cbor(&chain).map_err(|e| {
            ChunkStorageError::Persistence(format!("falha ao codificar chain CBOR: {e}"))
        })?;
        let replay_cbor = to_canonical_cbor(&replay_snapshot).map_err(|e| {
            ChunkStorageError::Persistence(format!("falha ao codificar replay CBOR: {e}"))
        })?;
        Ok(Some((chain_cbor, replay_cbor)))
    }

    fn save_router_state(
        &self,
        chain_cbor: &[u8],
        replay_cbor: &[u8],
    ) -> Result<(), ChunkStorageError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.execute("DELETE FROM omninode_chain_steps", [])
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.execute("DELETE FROM omninode_replay_nonces", [])
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT INTO omninode_router_state (id, version, chain_cbor, replay_cbor)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                 version = excluded.version,
                 chain_cbor = excluded.chain_cbor,
                 replay_cbor = excluded.replay_cbor",
            params![ROUTER_STATE_SCHEMA_VERSION, chain_cbor, replay_cbor],
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn load_legacy_router_state(
        &self,
    ) -> Result<Option<PersistedRouterStateBytes>, ChunkStorageError> {
        if self.conn.is_poisoned() {
            return Err(ChunkStorageError::LockPoisoned);
        }
        let conn_mutex = self.read_conn.as_ref().unwrap_or(&self.conn);
        let conn = conn_mutex
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT version, chain_cbor, replay_cbor FROM omninode_router_state WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        match row {
            Some((version, chain_cbor, replay_cbor)) => {
                if version != ROUTER_STATE_SCHEMA_VERSION {
                    return Err(ChunkStorageError::Persistence(format!(
                        "versão de esquema de omninode_router_state não suportada: esperado {ROUTER_STATE_SCHEMA_VERSION}, obtido {version}"
                    )));
                }
                Ok(Some((chain_cbor, replay_cbor)))
            }
            None => Ok(None),
        }
    }

    fn append_router_step(
        &self,
        step: &PersistedStepRecord,
        nonce: Option<&PersistedReplayNonce>,
    ) -> Result<(), ChunkStorageError> {
        let step_index = i64::try_from(step.step_index).map_err(|_| {
            ChunkStorageError::Persistence(format!(
                "step_index {} excede intervalo SQLite i64",
                step.step_index
            ))
        })?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT INTO omninode_chain_steps (step_index, input_digest, output_digest, step_hash)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                step_index,
                step.input_digest.as_slice(),
                step.output_digest.as_slice(),
                step.step_hash.as_slice(),
            ],
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        if let Some(nonce_rec) = nonce {
            tx.execute(
                "INSERT OR IGNORE INTO omninode_replay_nonces (session_id, nonce)
                 VALUES (?1, ?2)",
                params![nonce_rec.session_id.as_str(), nonce_rec.nonce.as_slice()],
            )
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn load_incremental_router_state(
        &self,
    ) -> Result<Option<PersistedIncrementalRouterState>, ChunkStorageError> {
        if self.conn.is_poisoned() {
            return Err(ChunkStorageError::LockPoisoned);
        }
        let conn_mutex = self.read_conn.as_ref().unwrap_or(&self.conn);
        let conn = conn_mutex
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;

        let mut steps_stmt = conn
            .prepare(
                "SELECT step_index, input_digest, output_digest, step_hash
                 FROM omninode_chain_steps
                 ORDER BY step_index ASC",
            )
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        let step_rows = steps_stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        let mut steps = Vec::new();
        for row in step_rows {
            let (raw_idx, raw_in, raw_out, raw_hash) =
                row.map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
            let step_index = u64::try_from(raw_idx).map_err(|_| {
                ChunkStorageError::Persistence(format!(
                    "step_index negativo inválido em omninode_chain_steps: {raw_idx}"
                ))
            })?;
            let input_digest: [u8; 32] = raw_in.try_into().map_err(|_| {
                ChunkStorageError::Persistence(
                    "input_digest inválido em omninode_chain_steps (esperado 32 bytes)".to_string(),
                )
            })?;
            let output_digest: [u8; 32] = raw_out.try_into().map_err(|_| {
                ChunkStorageError::Persistence(
                    "output_digest inválido em omninode_chain_steps (esperado 32 bytes)"
                        .to_string(),
                )
            })?;
            let step_hash: [u8; 32] = raw_hash.try_into().map_err(|_| {
                ChunkStorageError::Persistence(
                    "step_hash inválido em omninode_chain_steps (esperado 32 bytes)".to_string(),
                )
            })?;
            steps.push(PersistedStepRecord {
                step_index,
                input_digest,
                output_digest,
                step_hash,
            });
        }

        let mut nonces_stmt = conn
            .prepare(
                "SELECT session_id, nonce
                 FROM omninode_replay_nonces
                 ORDER BY rowid ASC",
            )
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        let nonce_rows = nonces_stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        let mut replay_nonces = Vec::new();
        for row in nonce_rows {
            let (session_id, raw_nonce) =
                row.map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
            let nonce: [u8; 16] = raw_nonce.try_into().map_err(|_| {
                ChunkStorageError::Persistence(
                    "nonce inválido em omninode_replay_nonces (esperado 16 bytes)".to_string(),
                )
            })?;
            replay_nonces.push(PersistedReplayNonce { session_id, nonce });
        }

        if steps.is_empty() && replay_nonces.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PersistedIncrementalRouterState {
                steps,
                replay_nonces,
            }))
        }
    }

    fn migrate_legacy_router_state(
        &self,
        steps: &[PersistedStepRecord],
        nonces: &[PersistedReplayNonce],
    ) -> Result<(), ChunkStorageError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        for step in steps {
            let step_index = i64::try_from(step.step_index).map_err(|_| {
                ChunkStorageError::Persistence(format!(
                    "step_index {} excede intervalo SQLite i64 na migração legada",
                    step.step_index
                ))
            })?;
            tx.execute(
                "INSERT OR IGNORE INTO omninode_chain_steps (step_index, input_digest, output_digest, step_hash)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    step_index,
                    step.input_digest.as_slice(),
                    step.output_digest.as_slice(),
                    step.step_hash.as_slice(),
                ],
            )
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        }

        for nonce_rec in nonces {
            tx.execute(
                "INSERT OR IGNORE INTO omninode_replay_nonces (session_id, nonce)
                 VALUES (?1, ?2)",
                params![nonce_rec.session_id.as_str(), nonce_rec.nonce.as_slice()],
            )
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        }

        tx.execute("DELETE FROM omninode_router_state WHERE id = 1", [])
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }
}

fn parse_quarantine_row(
    peer_id: String,
    violations: i64,
    strike_count: i64,
    banned_until: i64,
    last_violation: i64,
    last_reason_raw: String,
    updated_at: i64,
) -> Result<QuarantineRecord, QuarantineError> {
    let violations = u32::try_from(violations).map_err(|_| {
        QuarantineError::Persistence(format!(
            "valor inválido de violations em omninode_peer_quarantine: {violations}"
        ))
    })?;
    let strike_count = u32::try_from(strike_count).map_err(|_| {
        QuarantineError::Persistence(format!(
            "valor inválido de strike_count em omninode_peer_quarantine: {strike_count}"
        ))
    })?;
    let banned_until_unix_secs = u64::try_from(banned_until).map_err(|_| {
        QuarantineError::Persistence(format!(
            "valor inválido de banned_until_unix_secs em omninode_peer_quarantine: {banned_until}"
        ))
    })?;
    let last_violation_unix_secs = u64::try_from(last_violation).map_err(|_| {
        QuarantineError::Persistence(format!(
            "valor inválido de last_violation_unix_secs em omninode_peer_quarantine: {last_violation}"
        ))
    })?;
    let updated_at_unix_secs = u64::try_from(updated_at).map_err(|_| {
        QuarantineError::Persistence(format!(
            "valor inválido de updated_at_unix_secs em omninode_peer_quarantine: {updated_at}"
        ))
    })?;
    let last_reason = ViolationKind::parse_canonical(&last_reason_raw)?;

    Ok(QuarantineRecord {
        peer_id,
        violations,
        strike_count,
        banned_until_unix_secs,
        last_violation_unix_secs,
        last_reason,
        updated_at_unix_secs,
    })
}

impl QuarantineStore for SqliteChunkStore {
    fn load_record(&self, peer_id: &str) -> Result<Option<QuarantineRecord>, QuarantineError> {
        if self.conn.is_poisoned() {
            return Err(QuarantineError::LockPoisoned);
        }
        let conn_mutex = self.read_conn.as_ref().unwrap_or(&self.conn);
        let conn = conn_mutex
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let row: Option<(String, i64, i64, i64, i64, String, i64)> = conn
            .query_row(
                "SELECT peer_id, violations, strike_count, banned_until_unix_secs,
                        last_violation_unix_secs, last_reason, updated_at_unix_secs
                 FROM omninode_peer_quarantine
                 WHERE peer_id = ?1",
                params![peer_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;

        match row {
            Some((
                peer_id,
                violations,
                strike_count,
                banned_until,
                last_violation,
                last_reason,
                updated_at,
            )) => Ok(Some(parse_quarantine_row(
                peer_id,
                violations,
                strike_count,
                banned_until,
                last_violation,
                last_reason,
                updated_at,
            )?)),
            None => Ok(None),
        }
    }

    fn save_record(&self, record: &QuarantineRecord) -> Result<(), QuarantineError> {
        let violations = i64::from(record.violations);
        let strike_count = i64::from(record.strike_count);
        let banned_until = i64::try_from(record.banned_until_unix_secs).map_err(|_| {
            QuarantineError::Persistence(format!(
                "banned_until_unix_secs {} excede i64 SQLite",
                record.banned_until_unix_secs
            ))
        })?;
        let last_violation = i64::try_from(record.last_violation_unix_secs).map_err(|_| {
            QuarantineError::Persistence(format!(
                "last_violation_unix_secs {} excede i64 SQLite",
                record.last_violation_unix_secs
            ))
        })?;
        let updated_at = i64::try_from(record.updated_at_unix_secs).map_err(|_| {
            QuarantineError::Persistence(format!(
                "updated_at_unix_secs {} excede i64 SQLite",
                record.updated_at_unix_secs
            ))
        })?;

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT INTO omninode_peer_quarantine (
                peer_id, violations, strike_count, banned_until_unix_secs,
                last_violation_unix_secs, last_reason, updated_at_unix_secs
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(peer_id) DO UPDATE SET
                violations = excluded.violations,
                strike_count = excluded.strike_count,
                banned_until_unix_secs = excluded.banned_until_unix_secs,
                last_violation_unix_secs = excluded.last_violation_unix_secs,
                last_reason = excluded.last_reason,
                updated_at_unix_secs = excluded.updated_at_unix_secs",
            params![
                record.peer_id.as_str(),
                violations,
                strike_count,
                banned_until,
                last_violation,
                record.last_reason.as_str(),
                updated_at,
            ],
        )
        .map_err(|e| QuarantineError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn list_active_quarantines(
        &self,
        now_unix_secs: u64,
    ) -> Result<Vec<QuarantineRecord>, QuarantineError> {
        if self.conn.is_poisoned() {
            return Err(QuarantineError::LockPoisoned);
        }
        let now = i64::try_from(now_unix_secs).map_err(|_| {
            QuarantineError::Persistence(format!("now_unix_secs {now_unix_secs} excede i64 SQLite"))
        })?;
        let conn_mutex = self.read_conn.as_ref().unwrap_or(&self.conn);
        let conn = conn_mutex
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let mut stmt = conn
            .prepare(
                "SELECT peer_id, violations, strike_count, banned_until_unix_secs,
                        last_violation_unix_secs, last_reason, updated_at_unix_secs
                 FROM omninode_peer_quarantine
                 WHERE banned_until_unix_secs > ?1
                 ORDER BY banned_until_unix_secs DESC, peer_id ASC",
            )
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;
        let rows = stmt
            .query_map(params![now], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;

        let mut records = Vec::new();
        for row in rows {
            let (
                peer_id,
                violations,
                strike_count,
                banned_until,
                last_violation,
                last_reason,
                updated_at,
            ) = row.map_err(|e| QuarantineError::Persistence(e.to_string()))?;
            records.push(parse_quarantine_row(
                peer_id,
                violations,
                strike_count,
                banned_until,
                last_violation,
                last_reason,
                updated_at,
            )?);
        }
        Ok(records)
    }

    fn remove_record(&self, peer_id: &str) -> Result<bool, QuarantineError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;
        let affected = tx
            .execute(
                "DELETE FROM omninode_peer_quarantine WHERE peer_id = ?1",
                params![peer_id],
            )
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| QuarantineError::Persistence(e.to_string()))?;
        Ok(affected > 0)
    }
}

#[derive(Clone)]
pub struct ChunkStorage {
    store: Arc<dyn ChunkStore>,
    quarantine_store: Arc<dyn QuarantineStore>,
    encrypted_codec: Option<Arc<dyn EncryptedChunkCodec>>,
    ipfs_client: Option<Arc<KuboIpfsClient>>,
    read_semaphore: Arc<Semaphore>,
    health_semaphore: Arc<Semaphore>,
    read_timeout: Duration,
    health_check_timeout: Duration,
}

impl Default for ChunkStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkStorage {
    /// Cria um armazenamento apoiado por SQLite em memória (para testes efêmeros).
    pub fn new() -> Self {
        Self::in_memory().expect("falha ao inicializar banco SQLite em memória do OmniNode")
    }

    /// Abre um armazenamento durável de chunks e quarentena apoiado por SQLite WAL em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ChunkStorageError> {
        let store = Arc::new(SqliteChunkStore::open(path)?);
        let chunk_store: Arc<dyn ChunkStore> = Arc::clone(&store) as Arc<dyn ChunkStore>;
        let quarantine_store: Arc<dyn QuarantineStore> = store;
        Ok(Self::with_store(chunk_store).with_quarantine_store(quarantine_store))
    }

    /// Abre um armazenamento SQLite WAL em modo P4 estrito, rejeitando texto claro e chunks
    /// AEAD adulterados em todas as leituras e escritas (`I-07` / `I-08`).
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        codec: Arc<dyn EncryptedChunkCodec>,
    ) -> Result<Self, ChunkStorageError> {
        let store = Arc::new(SqliteChunkStore::open_encrypted(path, Arc::clone(&codec))?);
        let chunk_store: Arc<dyn ChunkStore> = Arc::clone(&store) as Arc<dyn ChunkStore>;
        let quarantine_store: Arc<dyn QuarantineStore> = store;
        Ok(Self::with_store(chunk_store)
            .with_quarantine_store(quarantine_store)
            .with_p4_codec(codec))
    }

    /// Abre um armazenamento SQLite WAL de acordo com o [`P4StorageMode`] configurado.
    ///
    /// Em [`P4StorageMode::StrictAead`] (padrão), ativa [`XChaCha20Poly1305ChunkCodec`]
    /// em modo *fail-closed*. Em [`P4StorageMode::LegacyUnencryptedOptOut`], abre o banco
    /// sem codec obrigatório exclusivamente para janelas de migração legada.
    pub fn open_with_mode(
        path: impl AsRef<Path>,
        mode: P4StorageMode,
    ) -> Result<Self, ChunkStorageError> {
        match mode {
            P4StorageMode::StrictAead => {
                Self::open_encrypted(path, Arc::new(XChaCha20Poly1305ChunkCodec))
            }
            P4StorageMode::LegacyUnencryptedOptOut => Self::open(path),
        }
    }

    /// Cria um armazenamento SQLite em memória com tratamento explícito de erro.
    pub fn in_memory() -> Result<Self, ChunkStorageError> {
        let store = Arc::new(SqliteChunkStore::in_memory()?);
        let chunk_store: Arc<dyn ChunkStore> = Arc::clone(&store) as Arc<dyn ChunkStore>;
        let quarantine_store: Arc<dyn QuarantineStore> = store;
        Ok(Self::with_store(chunk_store).with_quarantine_store(quarantine_store))
    }

    /// Cria um armazenamento SQLite em memória em modo P4 estrito com validação AEAD obrigatória.
    pub fn in_memory_encrypted(
        codec: Arc<dyn EncryptedChunkCodec>,
    ) -> Result<Self, ChunkStorageError> {
        let store = Arc::new(SqliteChunkStore::in_memory_encrypted(Arc::clone(&codec))?);
        let chunk_store: Arc<dyn ChunkStore> = Arc::clone(&store) as Arc<dyn ChunkStore>;
        let quarantine_store: Arc<dyn QuarantineStore> = store;
        Ok(Self::with_store(chunk_store)
            .with_quarantine_store(quarantine_store)
            .with_p4_codec(codec))
    }

    /// Cria um armazenamento SQLite em memória de acordo com o [`P4StorageMode`] configurado.
    pub fn in_memory_with_mode(mode: P4StorageMode) -> Result<Self, ChunkStorageError> {
        match mode {
            P4StorageMode::StrictAead => {
                Self::in_memory_encrypted(Arc::new(XChaCha20Poly1305ChunkCodec))
            }
            P4StorageMode::LegacyUnencryptedOptOut => Self::in_memory(),
        }
    }

    /// Constrói um `ChunkStorage` sobre uma implementação customizada de [`ChunkStore`].
    pub fn with_store(store: Arc<dyn ChunkStore>) -> Self {
        Self {
            store,
            quarantine_store: Arc::new(InMemoryQuarantineStore::new()),
            encrypted_codec: None,
            ipfs_client: None,
            read_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_READS)),
            health_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_HEALTH_CHECKS)),
            read_timeout: DEFAULT_READ_TIMEOUT,
            health_check_timeout: DEFAULT_HEALTH_CHECK_TIMEOUT,
        }
    }

    /// Acopla um cliente [`KuboIpfsClient`] validado via [`IpfsPinningConfig`] para pinning
    /// cifrado P4 e leitura verificada por digest `BLAKE3-256` + `SHA-256`.
    pub fn with_ipfs_pinning(
        mut self,
        config: &IpfsPinningConfig,
    ) -> Result<Self, ChunkStorageError> {
        let client = config.build_client()?;
        self.ipfs_client = Some(Arc::new(client));
        Ok(self)
    }

    /// Acopla diretamente uma instância compartilhada de [`KuboIpfsClient`].
    pub fn with_ipfs_client(mut self, client: Arc<KuboIpfsClient>) -> Self {
        self.ipfs_client = Some(client);
        self
    }

    /// Retorna o [`KuboIpfsClient`] configurado, caso o pinning IPFS Kubo esteja ativo.
    pub fn ipfs_client(&self) -> Option<&Arc<KuboIpfsClient>> {
        self.ipfs_client.as_ref()
    }

    /// Retorna `true` quando o pinning remoto IPFS Kubo está acoplado a este armazenamento.
    pub fn has_ipfs_pinning(&self) -> bool {
        self.ipfs_client.is_some()
    }

    /// Acopla o [`EncryptedChunkCodec`] P4 para exigir validação de envelope cifrado e digest
    /// `BLAKE3-256` em todas as operações de escrita e leitura de chunks.
    pub fn with_p4_codec(mut self, codec: Arc<dyn EncryptedChunkCodec>) -> Self {
        self.encrypted_codec = Some(codec);
        self
    }

    /// Retorna o [`EncryptedChunkCodec`] configurado, caso o modo P4 estrito esteja ativo.
    pub fn p4_codec(&self) -> Option<&Arc<dyn EncryptedChunkCodec>> {
        self.encrypted_codec.as_ref()
    }

    /// Retorna o [`P4StorageMode`] efetivo deste armazenamento de chunks.
    pub fn p4_storage_mode(&self) -> P4StorageMode {
        if self.encrypted_codec.is_some() {
            P4StorageMode::StrictAead
        } else {
            P4StorageMode::LegacyUnencryptedOptOut
        }
    }

    /// Retorna `true` quando o modo P4 AEAD estrito (`StrictAead`) está ativo.
    pub fn is_p4_strict_aead(&self) -> bool {
        self.p4_storage_mode().is_strict_aead()
    }

    /// Injeta um [`QuarantineStore`] customizado (ex.: SQLite WAL ou double fail-closed em testes).
    pub fn with_quarantine_store(mut self, quarantine_store: Arc<dyn QuarantineStore>) -> Self {
        self.quarantine_store = quarantine_store;
        self
    }

    /// Retorna referência compartilhada ao [`QuarantineStore`] acoplado a este armazenamento.
    pub fn quarantine_store(&self) -> Arc<dyn QuarantineStore> {
        Arc::clone(&self.quarantine_store)
    }
}

impl QuarantineStore for ChunkStorage {
    fn load_record(&self, peer_id: &str) -> Result<Option<QuarantineRecord>, QuarantineError> {
        self.quarantine_store.load_record(peer_id)
    }

    fn save_record(&self, record: &QuarantineRecord) -> Result<(), QuarantineError> {
        self.quarantine_store.save_record(record)
    }

    fn list_active_quarantines(
        &self,
        now_unix_secs: u64,
    ) -> Result<Vec<QuarantineRecord>, QuarantineError> {
        self.quarantine_store.list_active_quarantines(now_unix_secs)
    }

    fn remove_record(&self, peer_id: &str) -> Result<bool, QuarantineError> {
        self.quarantine_store.remove_record(peer_id)
    }
}

impl ChunkStorage {
    /// Configura o tempo limite máximo para leituras assíncronas de chunks.
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Configura o tempo limite máximo para verificações assíncronas de saúde.
    pub fn with_health_check_timeout(mut self, timeout: Duration) -> Self {
        self.health_check_timeout = timeout;
        self
    }

    /// Configura o limite máximo de leituras assíncronas simultâneas.
    pub fn with_max_concurrent_reads(mut self, max_concurrent_reads: usize) -> Self {
        self.read_semaphore = Arc::new(Semaphore::new(max_concurrent_reads.max(1)));
        self
    }

    /// Retorna o tempo limite configurado para verificações assíncronas de saúde.
    pub fn health_check_timeout(&self) -> Duration {
        self.health_check_timeout
    }

    fn active_codec(&self) -> &dyn EncryptedChunkCodec {
        match self.encrypted_codec.as_deref() {
            Some(codec) => codec,
            None => &XChaCha20Poly1305ChunkCodec,
        }
    }

    pub fn put(&self, cid: CidV1, data: Vec<u8>) -> Result<(), ChunkStorageError> {
        if let Some(codec) = &self.encrypted_codec {
            codec
                .decode_and_validate_chunk(&data)
                .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        }
        self.store.put_chunk(&cid.to_string_repr(), &data)
    }

    pub fn get(&self, cid: &CidV1) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        self.get_by_cid_str(&cid.to_string_repr())
    }

    pub fn get_by_cid_str(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let result = self.store.get_chunk(cid)?;
        if let (Some(codec), Some(bytes)) = (&self.encrypted_codec, result.as_ref()) {
            codec
                .decode_and_validate_chunk(bytes)
                .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        }
        Ok(result)
    }

    /// Valida e persiste um chunk cifrado P4 (`EncryptedStorageEnvelope` + `ciphertext`)
    /// no [`ChunkStore`], rejeitando texto claro ou digest inválido em modo *fail-closed*.
    pub fn put_encrypted(
        &self,
        cid: CidV1,
        envelope: &EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<(), ChunkStorageError> {
        self.store.put_encrypted_chunk(
            &cid.to_string_repr(),
            envelope,
            ciphertext,
            self.active_codec(),
        )
    }

    /// Cifra `plaintext` com `XChaCha20-Poly1305` via [`EncryptedChunkCodec`] e persiste
    /// o envelope autenticado + ciphertext no [`ChunkStore`].
    pub fn seal_and_put(
        &self,
        cid: CidV1,
        key: &[u8; XCHACHA20_KEY_BYTES],
        plaintext: &[u8],
    ) -> Result<EncryptedStorageEnvelope, ChunkStorageError> {
        let codec = self.active_codec();
        let (envelope, ciphertext) = codec
            .seal_chunk(key, plaintext)
            .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        self.store
            .put_encrypted_chunk(&cid.to_string_repr(), &envelope, &ciphertext, codec)?;
        Ok(envelope)
    }

    /// Lê e valida *fail-closed* um chunk cifrado P4 (envelope + integridade `BLAKE3-256`).
    pub fn get_encrypted(
        &self,
        cid: &CidV1,
    ) -> Result<Option<(EncryptedStorageEnvelope, Vec<u8>)>, ChunkStorageError> {
        self.get_encrypted_by_cid_str(&cid.to_string_repr())
    }

    /// Lê e valida *fail-closed* um chunk cifrado P4 por representação string do CID.
    pub fn get_encrypted_by_cid_str(
        &self,
        cid: &str,
    ) -> Result<Option<(EncryptedStorageEnvelope, Vec<u8>)>, ChunkStorageError> {
        self.store.get_encrypted_chunk(cid, self.active_codec())
    }

    /// Valida e persiste de forma assíncrona um chunk cifrado P4 por string CID via
    /// `spawn_blocking`, rejeitando texto claro ou digest `BLAKE3-256` divergente.
    pub async fn put_encrypted_by_cid_str_async(
        &self,
        cid: impl Into<String>,
        envelope: EncryptedStorageEnvelope,
        ciphertext: Vec<u8>,
    ) -> Result<(), ChunkStorageError> {
        let cid = cid.into();
        let store = Arc::clone(&self.store);
        let codec: Arc<dyn EncryptedChunkCodec> = self
            .encrypted_codec
            .clone()
            .unwrap_or_else(|| Arc::new(XChaCha20Poly1305ChunkCodec));
        tokio::task::spawn_blocking(move || {
            store.put_encrypted_chunk(&cid, &envelope, &ciphertext, codec.as_ref())
        })
        .await
        .map_err(|err| {
            ChunkStorageError::Persistence(format!(
                "falha na tarefa bloqueante de escrita de chunk cifrado P4: {err}"
            ))
        })?
    }

    /// Lê e valida *fail-closed* de forma assíncrona um chunk cifrado P4 por string CID
    /// via `spawn_blocking`, com limite de concorrência e timeout.
    pub async fn get_encrypted_by_cid_str_async(
        &self,
        cid: impl Into<String>,
    ) -> Result<Option<(EncryptedStorageEnvelope, Vec<u8>)>, ChunkStorageError> {
        let cid = cid.into();
        let deadline = Instant::now() + self.read_timeout;
        let permit = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            Arc::clone(&self.read_semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| ChunkStorageError::Timeout)?
        .map_err(|_| ChunkStorageError::LockPoisoned)?;

        let store = Arc::clone(&self.store);
        let codec: Arc<dyn EncryptedChunkCodec> = self
            .encrypted_codec
            .clone()
            .unwrap_or_else(|| Arc::new(XChaCha20Poly1305ChunkCodec));
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.get_encrypted_chunk(&cid, codec.as_ref())
        });

        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::time::timeout(remaining, handle)
            .await
            .map_err(|_| ChunkStorageError::Timeout)?
            .map_err(|err| {
                ChunkStorageError::Persistence(format!(
                    "falha na tarefa bloqueante de leitura de chunk cifrado P4: {err}"
                ))
            })?
    }

    /// Lê, valida digest `BLAKE3-256`, autentica a tag `XChaCha20-Poly1305` e decifra
    /// o payload original do chunk P4 em modo *fail-closed*.
    pub fn open_encrypted_chunk(
        &self,
        cid: &CidV1,
        key: &[u8; XCHACHA20_KEY_BYTES],
    ) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let codec = self.active_codec();
        let Some((envelope, ciphertext)) = self
            .store
            .get_encrypted_chunk(&cid.to_string_repr(), codec)?
        else {
            return Ok(None);
        };
        let plaintext = codec
            .open_chunk(key, &envelope, &ciphertext)
            .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
        Ok(Some(plaintext))
    }

    /// Carrega atomicamente `(chain_cbor, replay_cbor)` do roteador persistidos no SQLite WAL.
    pub fn load_router_state(
        &self,
    ) -> Result<Option<PersistedRouterStateBytes>, ChunkStorageError> {
        self.store.load_router_state()
    }

    /// Persiste atomicamente `(chain_cbor, replay_cbor)` do roteador no SQLite WAL.
    pub fn save_router_state(
        &self,
        chain_cbor: &[u8],
        replay_cbor: &[u8],
    ) -> Result<(), ChunkStorageError> {
        self.store.save_router_state(chain_cbor, replay_cbor)
    }

    /// Persiste atomicamente `(chain_cbor, replay_cbor)` de forma assíncrona via `spawn_blocking`
    /// para não bloquear workers do runtime Tokio nem reter travas do roteador durante I/O.
    pub async fn save_router_state_async(
        &self,
        chain_cbor: Vec<u8>,
        replay_cbor: Vec<u8>,
    ) -> Result<(), ChunkStorageError> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.save_router_state(&chain_cbor, &replay_cbor))
            .await
            .map_err(|err| {
                ChunkStorageError::Persistence(format!(
                    "falha na tarefa bloqueante de persistência de estado do roteador: {err}"
                ))
            })?
    }

    /// Persiste incrementalmente um único passo da `InferenceChain` e nonce opcional no SQLite WAL.
    pub fn append_router_step(
        &self,
        step: &PersistedStepRecord,
        nonce: Option<&PersistedReplayNonce>,
    ) -> Result<(), ChunkStorageError> {
        self.store.append_router_step(step, nonce)
    }

    /// Persiste incrementalmente um único passo da `InferenceChain` e nonce opcional de forma
    /// assíncrona via `spawn_blocking`, sem bloquear workers Tokio nem reter travas do roteador.
    pub async fn append_router_step_async(
        &self,
        step: PersistedStepRecord,
        nonce: Option<PersistedReplayNonce>,
    ) -> Result<(), ChunkStorageError> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.append_router_step(&step, nonce.as_ref()))
            .await
            .map_err(|err| {
                ChunkStorageError::Persistence(format!(
                    "falha na tarefa bloqueante de persistência incremental do roteador: {err}"
                ))
            })?
    }

    /// Carrega o estado incremental persistido nas tabelas `omninode_chain_steps` e `omninode_replay_nonces`.
    pub fn load_incremental_router_state(
        &self,
    ) -> Result<Option<PersistedIncrementalRouterState>, ChunkStorageError> {
        self.store.load_incremental_router_state()
    }

    /// Carrega apenas a linha legada em `omninode_router_state` para migração única na inicialização.
    pub fn load_legacy_router_state(
        &self,
    ) -> Result<Option<PersistedRouterStateBytes>, ChunkStorageError> {
        self.store.load_legacy_router_state()
    }

    /// Migra atomicamente o estado legado validado para as tabelas incrementais.
    pub fn migrate_legacy_router_state(
        &self,
        steps: &[PersistedStepRecord],
        nonces: &[PersistedReplayNonce],
    ) -> Result<(), ChunkStorageError> {
        self.store.migrate_legacy_router_state(steps, nonces)
    }

    /// Lê um chunk por CID de forma assíncrona via `spawn_blocking`,
    /// com limite de concorrência (semáforo) e timeout.
    pub async fn get_by_cid_str_async(
        &self,
        cid: impl Into<String>,
    ) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let cid = cid.into();
        let deadline = Instant::now() + self.read_timeout;
        let permit = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            Arc::clone(&self.read_semaphore).acquire_owned(),
        )
        .await
        .map_err(|_| ChunkStorageError::Timeout)?
        .map_err(|_| ChunkStorageError::LockPoisoned)?;

        let store = Arc::clone(&self.store);
        let codec = self.encrypted_codec.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let result = store.get_chunk(&cid)?;
            if let (Some(codec), Some(bytes)) = (codec.as_ref(), result.as_ref()) {
                codec
                    .decode_and_validate_chunk(bytes)
                    .map_err(|e| ChunkStorageError::EncryptedChunkRejected(e.to_string()))?;
            }
            Ok(result)
        });

        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::time::timeout(remaining, handle)
            .await
            .map_err(|_| ChunkStorageError::Timeout)?
            .map_err(|err| {
                ChunkStorageError::Persistence(format!(
                    "falha na tarefa bloqueante de leitura de chunk: {err}"
                ))
            })?
    }

    /// Verifica se o armazenamento local de chunks SQLite WAL está saudável e acessível.
    pub fn is_healthy(&self) -> bool {
        self.store.health_check().is_ok()
    }

    /// Verifica de forma assíncrona via `spawn_blocking` se o armazenamento local de chunks
    /// está saudável dentro do timeout configurado.
    pub async fn is_healthy_async(&self) -> bool {
        let deadline = Instant::now() + self.health_check_timeout;
        let Ok(Ok(permit)) = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            Arc::clone(&self.health_semaphore).acquire_owned(),
        )
        .await
        else {
            return false;
        };

        let store = Arc::clone(&self.store);
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.health_check()
        });

        let remaining = deadline.saturating_duration_since(Instant::now());
        matches!(
            tokio::time::timeout(remaining, handle).await,
            Ok(Ok(Ok(())))
        )
    }

    /// Envia e fixa um ciphertext cifrado P4 no nó IPFS Kubo acoplado, retornando o recibo de
    /// pinning e o digest `SHA-256` do ciphertext para verificação posterior.
    pub async fn pin_encrypted_chunk(
        &self,
        envelope: &EncryptedStorageEnvelope,
        ciphertext: &[u8],
    ) -> Result<IpfsPinResult, ChunkStorageError> {
        let client = self.ipfs_client.as_ref().ok_or_else(|| {
            ChunkStorageError::IpfsPinning(
                "cliente IPFS Kubo não configurado neste ChunkStorage".to_string(),
            )
        })?;
        let receipt = client
            .add_and_pin_encrypted(envelope, ciphertext)
            .await
            .map_err(map_p4_storage_error)?;
        let ciphertext_sha256: [u8; 32] = Sha256::digest(ciphertext).into();
        Ok(IpfsPinResult {
            receipt,
            ciphertext_sha256,
        })
    }

    /// Baixa o ciphertext do IPFS Kubo via [`KuboIpfsClient::fetch_verified_ciphertext`]
    /// (validando envelope AEAD e digest `BLAKE3-256`) e verifica *fail-closed* o digest
    /// `SHA-256` esperado em tempo constante.
    pub async fn fetch_verified_ciphertext(
        &self,
        envelope: &EncryptedStorageEnvelope,
        expected_sha256: &[u8; 32],
    ) -> Result<Vec<u8>, ChunkStorageError> {
        let client = self.ipfs_client.as_ref().ok_or_else(|| {
            ChunkStorageError::IpfsPinning(
                "cliente IPFS Kubo não configurado neste ChunkStorage".to_string(),
            )
        })?;
        let ciphertext = client
            .fetch_verified_ciphertext(envelope)
            .await
            .map_err(map_p4_storage_error)?;
        let actual_sha256: [u8; 32] = Sha256::digest(&ciphertext).into();
        let mut diff = 0u8;
        for (a, b) in actual_sha256.iter().zip(expected_sha256.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(ChunkStorageError::IpfsDigestMismatch {
                expected: hex::encode(expected_sha256),
                actual: hex::encode(actual_sha256),
            });
        }
        Ok(ciphertext)
    }

    /// Consulta o veredito de deal Filecoin para o envelope cifrado.
    ///
    /// Na fase 1 (acoplamento exclusivo de [`KuboIpfsClient`]), retorna explicitamente
    /// [`DealVerdict::Hold`] para toda consulta Filecoin até a ativação da fase 2.
    pub fn query_filecoin_deal_verdict(
        &self,
        _envelope: &EncryptedStorageEnvelope,
        _query: &FilecoinDealQuery,
    ) -> DealVerdict {
        DealVerdict::Hold
    }
}

fn map_p4_storage_error(err: P4StorageError) -> ChunkStorageError {
    match err {
        P4StorageError::DigestMismatch { .. }
        | P4StorageError::PlaintextUploadForbidden { .. }
        | P4StorageError::InvalidEnvelope(_)
        | P4StorageError::AeadFailure => ChunkStorageError::EncryptedChunkRejected(err.to_string()),
        other => ChunkStorageError::IpfsPinning(other.to_string()),
    }
}

/// Inicializa o [`ChunkStorage`] do daemon `omninode` em modo P4 estrito com
/// [`XChaCha20Poly1305ChunkCodec`] (`I-07`, `I-08`, `P2P-AC15`, `P2P-AC16`).
///
/// - Se `storage_path` for `Some(path)`, abre o armazenamento SQLite WAL cifrado.
/// - Se `storage_path` for `None` e `allow_volatile` for `true`, abre o armazenamento
///   SQLite em memória cifrado.
/// - Caso contrário, falha de forma fechada (*fail-closed*).
pub fn build_daemon_chunk_storage(
    storage_path: Option<&Path>,
    allow_volatile: bool,
) -> Result<ChunkStorage, ChunkStorageError> {
    let codec: Arc<dyn EncryptedChunkCodec> = Arc::new(XChaCha20Poly1305ChunkCodec);
    if let Some(path) = storage_path {
        ChunkStorage::open_encrypted(path, codec)
    } else if allow_volatile {
        ChunkStorage::in_memory_encrypted(codec)
    } else {
        Err(ChunkStorageError::Persistence(
            "Inicialização bloqueada (fail-closed): defina OMNINODE_STORAGE_PATH para persistência durável SQLite WAL ou passe --allow-volatile-state explicitamente para autorizar execução volátil."
                .to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_chunk_storage_returns_error_and_marks_unhealthy() {
        let sqlite_store = Arc::new(SqliteChunkStore::in_memory().expect("in-memory sqlite"));
        let storage = ChunkStorage::with_store(sqlite_store.clone());
        assert!(storage.is_healthy());

        let poison_store = Arc::clone(&sqlite_store);
        let _ = std::thread::spawn(move || {
            if let Ok(_guard) = poison_store.conn.lock() {
                panic!("envenenamento intencional para teste");
            }
        })
        .join();

        assert!(!storage.is_healthy());
        let cid = CidV1::from_bytes(b"hello");
        assert_eq!(
            storage.put(cid.clone(), b"hello".to_vec()),
            Err(ChunkStorageError::LockPoisoned)
        );
        assert_eq!(storage.get(&cid), Err(ChunkStorageError::LockPoisoned));
        assert_eq!(
            storage.get_by_cid_str(&cid.to_string_repr()),
            Err(ChunkStorageError::LockPoisoned)
        );
        assert_eq!(
            storage.load_router_state(),
            Err(ChunkStorageError::LockPoisoned)
        );
        assert_eq!(
            storage.save_router_state(b"chain", b"replay"),
            Err(ChunkStorageError::LockPoisoned)
        );
        let dummy_step = PersistedStepRecord {
            step_index: 0,
            input_digest: [0u8; 32],
            output_digest: [1u8; 32],
            step_hash: [2u8; 32],
        };
        assert_eq!(
            storage.append_router_step(&dummy_step, None),
            Err(ChunkStorageError::LockPoisoned)
        );
        assert_eq!(
            storage.load_incremental_router_state(),
            Err(ChunkStorageError::LockPoisoned)
        );
        assert_eq!(
            storage.load_legacy_router_state(),
            Err(ChunkStorageError::LockPoisoned)
        );
    }

    #[test]
    fn sqlite_chunk_store_persists_and_reloads_router_state_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-omninode-router-state-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db_path = dir.join("omninode.db");

        {
            let storage = ChunkStorage::open(&db_path).expect("abrir SQLite WAL");
            assert_eq!(storage.load_router_state().unwrap(), None);
            storage
                .save_router_state(b"chain-v1", b"replay-v1")
                .expect("salvar estado inicial");
            assert_eq!(
                storage.load_router_state().unwrap(),
                Some((b"chain-v1".to_vec(), b"replay-v1".to_vec()))
            );
            storage
                .save_router_state(b"chain-v2", b"replay-v2")
                .expect("atualizar estado atomicamente");
        }

        {
            let reopened = ChunkStorage::open(&db_path).expect("reabrir SQLite WAL");
            assert_eq!(
                reopened.load_router_state().unwrap(),
                Some((b"chain-v2".to_vec(), b"replay-v2".to_vec()))
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_chunk_store_appends_steps_and_migrates_legacy_state_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-omninode-incremental-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db_path = dir.join("omninode.db");

        let step0 = PersistedStepRecord::from_step_node(&InferenceStepNode::new(
            0,
            Digest32([0x10; 32]),
            Digest32([0x20; 32]),
        ));
        let step1 = PersistedStepRecord::from_step_node(&InferenceStepNode::new(
            1,
            Digest32([0x20; 32]),
            Digest32([0x30; 32]),
        ));
        let nonce0 = PersistedReplayNonce {
            session_id: "sess-a".to_string(),
            nonce: [0xaa; 16],
        };

        {
            let storage = ChunkStorage::open(&db_path).expect("abrir SQLite WAL");
            assert_eq!(storage.load_incremental_router_state().unwrap(), None);
            storage
                .append_router_step(&step0, Some(&nonce0))
                .expect("inserir passo 0");
            storage
                .append_router_step(&step1, None)
                .expect("inserir passo 1");
            // Inserção duplicada de step_index deve falhar fechado (append-only)
            assert!(storage.append_router_step(&step0, None).is_err());
        }

        {
            let reopened = ChunkStorage::open(&db_path).expect("reabrir SQLite WAL");
            let loaded = reopened
                .load_incremental_router_state()
                .expect("carregar incremental")
                .expect("estado incremental deve existir");
            assert_eq!(loaded.steps, vec![step0.clone(), step1.clone()]);
            assert_eq!(loaded.replay_nonces, vec![nonce0.clone()]);
            assert_eq!(reopened.load_legacy_router_state().unwrap(), None);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
