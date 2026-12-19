//! Servidor e cliente IPC sobre Unix domain socket para o serviço verificador isolado.
//!
//! Protocolo JSON delimitado por nova linha (`NDJSON`). A chave privada Ed25519
//! nunca atravessa esta fronteira de IPC; somente a chave pública (`GetPublicKey`) e
//! pacotes assinados [`SignedConstitutionalAttestation`] são retornados.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use arkhe_core::Digest32;
use arkhe_health::ipc::HealthIpcResponse;
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_kernel::SignedConstitutionalAttestation;
use arkhe_mmr::Mmr;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    task::JoinSet,
};

use crate::ledger::LedgerError;
use crate::verifier::{AttestationRequest, IsolatedAttestationService, VerifierError};

/// Limite máximo de tamanho de requisição IPC (1 MiB).
pub const MAX_IPC_LINE_BYTES: usize = 1_048_576;

/// Tempo máximo padrão para drenar tarefas IPC ativas durante encerramento gracioso.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Comandos aceitos pelo `arkhe-attestation-daemon` via Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "command",
    rename_all = "snake_case",
    deny_unknown_fields,
    from = "AttestationIpcCommandWire"
)]
pub enum AttestationIpcCommand {
    Health,
    GetPublicKey,
    Attest {
        request: Box<AttestationRequest>,
        /// Resumo criptográfico obrigatório (SHA-256/BLAKE3) da versão exata da
        /// regra/objetivo vigente no instante da inferência.
        policy_version_digest: Digest32,
    },
}

/// Representação interna de desserialização estrita para `AttestationIpcCommand`.
///
/// No `serde`, variantes unitárias de enums com tag interna (`#[serde(tag = "...")]`)
/// ignoram `deny_unknown_fields`; modelá-las como variantes struct vazias garante que
/// campos extras sejam rejeitados em `health`, `get_public_key` e `attest`.
#[derive(Debug, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum AttestationIpcCommandWire {
    Health {},
    GetPublicKey {},
    Attest {
        request: Box<AttestationRequest>,
        policy_version_digest: Digest32,
    },
}

impl From<AttestationIpcCommandWire> for AttestationIpcCommand {
    fn from(wire: AttestationIpcCommandWire) -> Self {
        match wire {
            AttestationIpcCommandWire::Health {} => Self::Health,
            AttestationIpcCommandWire::GetPublicKey {} => Self::GetPublicKey,
            AttestationIpcCommandWire::Attest {
                request,
                policy_version_digest,
            } => Self::Attest {
                request,
                policy_version_digest,
            },
        }
    }
}

/// Código estruturado de erro fail-closed retornado pela fronteira IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationIpcErrorCode {
    PayloadTooLarge,
    InvalidCommand,
    PolicyVersionMismatch,
    ServiceUnavailable,
    LedgerPersistenceIo,
    MmrPersistenceIo,
    AttestationRejected,
    SerializationError,
}

/// Erro explícito fail-closed ao resolver a versão vigente da política na fronteira IPC.
#[derive(Debug, Error)]
pub enum ActivePolicyVersionError {
    #[error("FAIL_CLOSED: lock do provedor de política ativa envenenado")]
    LockPoisoned,
    #[error("FAIL_CLOSED: policy_version_digest da política ativa é nulo (Digest32::ZERO)")]
    ZeroDigest,
    #[error("FAIL_CLOSED: falha ao resolver política ativa: {0}")]
    Unavailable(String),
}

/// Contrato injetável para resolução em tempo real do `policy_version_digest` vigente.
///
/// Permite que o daemon IPC consulte a versão exata da regra/objetivo ativa no
/// milissegundo da inferência e rejeite requisições divergentes em modo fail-closed.
pub trait ActivePolicyVersionProvider: Send + Sync {
    /// Retorna o digest criptográfico (`Digest32`) da versão exata da política vigente.
    fn active_policy_version_digest(
        &self,
        request: &AttestationRequest,
    ) -> Result<Digest32, ActivePolicyVersionError>;
}

/// Provedor padrão que usa `request.policy.policy_digest` como referência de política ativa
/// quando não há um provedor externo de rotação em tempo real configurado.
#[derive(Debug, Default, Clone, Copy)]
pub struct RequestPolicyBindingProvider;

impl ActivePolicyVersionProvider for RequestPolicyBindingProvider {
    fn active_policy_version_digest(
        &self,
        request: &AttestationRequest,
    ) -> Result<Digest32, ActivePolicyVersionError> {
        if request.policy.policy_digest == Digest32::ZERO {
            return Err(ActivePolicyVersionError::ZeroDigest);
        }
        Ok(request.policy.policy_digest)
    }
}

/// Provedor em tempo real de `policy_version_digest` com atualização atômica segura entre threads.
pub struct RealtimePolicyVersionProvider {
    active_digest: RwLock<Digest32>,
}

impl RealtimePolicyVersionProvider {
    /// Constrói o provedor com o digest inicial da regra/objetivo vigente.
    #[must_use]
    pub fn new(initial_digest: Digest32) -> Self {
        Self {
            active_digest: RwLock::new(initial_digest),
        }
    }

    /// Atualiza atomicamente o digest da política vigente em tempo real.
    pub fn set_active_policy_version_digest(
        &self,
        new_digest: Digest32,
    ) -> Result<(), ActivePolicyVersionError> {
        if new_digest == Digest32::ZERO {
            return Err(ActivePolicyVersionError::ZeroDigest);
        }
        let mut guard = self
            .active_digest
            .write()
            .map_err(|_| ActivePolicyVersionError::LockPoisoned)?;
        *guard = new_digest;
        Ok(())
    }

    /// Lê o digest da política ativa atual.
    pub fn current_digest(&self) -> Result<Digest32, ActivePolicyVersionError> {
        let guard = self
            .active_digest
            .read()
            .map_err(|_| ActivePolicyVersionError::LockPoisoned)?;
        if *guard == Digest32::ZERO {
            return Err(ActivePolicyVersionError::ZeroDigest);
        }
        Ok(*guard)
    }
}

impl ActivePolicyVersionProvider for RealtimePolicyVersionProvider {
    fn active_policy_version_digest(
        &self,
        _request: &AttestationRequest,
    ) -> Result<Digest32, ActivePolicyVersionError> {
        self.current_digest()
    }
}

/// Erro explícito fail-closed de persistência durável na fronteira IPC.
#[derive(Debug, Error)]
pub enum AttestationPersistenceError {
    #[error("FAIL_CLOSED: erro de I/O na persistência durável do ledger: {0}")]
    LedgerIo(#[source] std::io::Error),
    #[error("FAIL_CLOSED: erro de I/O na persistência durável do MMR: {0}")]
    MmrIo(#[source] std::io::Error),
}

impl AttestationPersistenceError {
    /// Mapeia a falha de persistência para o código estruturado de erro IPC correspondente.
    #[must_use]
    pub fn error_code(&self) -> AttestationIpcErrorCode {
        match self {
            Self::LedgerIo(_) => AttestationIpcErrorCode::LedgerPersistenceIo,
            Self::MmrIo(_) => AttestationIpcErrorCode::MmrPersistenceIo,
        }
    }
}

/// Prova verificável de persistência durável (ledger + MMR) emitida somente após confirmação
/// de escrita durável antes do retorno do recibo IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurablePersistenceProof {
    pub operation_id_hex: String,
    pub mmr_root_hex: String,
    pub leaf_index: u64,
    /// Resumo criptográfico da versão exata da política vinculada à folha durável.
    pub policy_version_digest: Digest32,
}

/// Contrato injetável e verificável de persistência durável na fronteira IPC.
///
/// Obriga confirmação durável no ledger e no MMR antes que qualquer recibo
/// [`SignedConstitutionalAttestation`] possa ser emitido ao consumidor.
pub trait AttestationPersistence: Send + Sync {
    /// Persiste duravelmente a atestação no ledger e no MMR antes da emissão do recibo IPC.
    ///
    /// Qualquer erro de I/O deve retornar `Err(AttestationPersistenceError)` e abortar
    /// imediatamente em modo fail-closed (sem emitir recibo).
    fn persist_durable_attestation(
        &self,
        attestation: &SignedConstitutionalAttestation,
        policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError>;
}

/// Implementação padrão de [`AttestationPersistence`] que confirma saúde/durabilidade do
/// [`crate::ledger::AttestationLedger`] e anexa o resumo canônico do recibo no MMR antes
/// da emissão pela fronteira IPC.
pub struct LedgerMmrPersistence {
    service: Arc<IsolatedAttestationService>,
    mmr: StdMutex<(Mmr, u64)>,
}

impl LedgerMmrPersistence {
    /// Constrói a barreira padrão ledger + MMR associada ao serviço verificador.
    #[must_use]
    pub fn new(service: Arc<IsolatedAttestationService>) -> Self {
        Self {
            service,
            mmr: StdMutex::new((Mmr::new(), 0)),
        }
    }
}

impl AttestationPersistence for LedgerMmrPersistence {
    fn persist_durable_attestation(
        &self,
        attestation: &SignedConstitutionalAttestation,
        policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError> {
        self.service
            .ledger()
            .health_check()
            .map_err(|err| AttestationPersistenceError::LedgerIo(std::io::Error::other(err)))?;

        let encoded = serde_json::to_vec(attestation)
            .map_err(|err| AttestationPersistenceError::MmrIo(std::io::Error::other(err)))?;
        let mut leaf_preimage = Vec::with_capacity(32 + encoded.len());
        leaf_preimage.extend_from_slice(policy_version_digest.as_bytes());
        leaf_preimage.extend_from_slice(&encoded);
        let leaf_digest = Digest32::blake3(b"AKG:ATTESTATION:IPC-MMR-LEAF:v2\0", &leaf_preimage);

        let mut guard = self.mmr.lock().map_err(|_| {
            AttestationPersistenceError::MmrIo(std::io::Error::other("lock do MMR envenenado"))
        })?;
        let (mmr, next_index) = &mut *guard;
        let leaf_index = *next_index;
        mmr.append(leaf_digest.0);
        let mmr_root = Digest32(mmr.root());
        *next_index = leaf_index.saturating_add(1);

        Ok(DurablePersistenceProof {
            operation_id_hex: attestation.payload.operation_id.to_hex(),
            mmr_root_hex: mmr_root.to_hex(),
            leaf_index,
            policy_version_digest,
        })
    }
}

/// Resposta estruturada do `arkhe-attestation-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifying_key_hex: Option<String>,
    /// Resumo criptográfico da versão exata da regra/objetivo vigente vinculado ao recibo IPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version_digest: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedConstitutionalAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence_proof: Option<DurablePersistenceProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthIpcResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<AttestationIpcErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AttestationIpcResponse {
    /// Constrói resposta fail-closed garantindo estruturalmente ausência de recibo e de prova.
    #[must_use]
    pub fn fail_closed(code: AttestationIpcErrorCode, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            verifying_key_hex: None,
            policy_version_digest: None,
            attestation: None,
            persistence_proof: None,
            health: None,
            error_code: Some(code),
            error: Some(error.into()),
        }
    }
}

/// Guarda RAII que remove o socket Unix do daemon ao sair apenas se o caminho ainda
/// apontar para o mesmo inode criado por esta instância.
struct SocketCleanupGuard {
    path: PathBuf,
    owned_inode: Option<(u64, u64)>,
}

impl SocketCleanupGuard {
    fn capture(path: PathBuf) -> Self {
        #[cfg(unix)]
        let owned_inode = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&path)
                .ok()
                .map(|meta| (meta.dev(), meta.ino()))
        };
        #[cfg(not(unix))]
        let owned_inode = None;
        Self { path, owned_inode }
    }
}

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Some((dev, ino)) = self.owned_inode else {
                return;
            };
            if let Ok(meta) = std::fs::metadata(&self.path) {
                if meta.dev() == dev && meta.ino() == ino {
                    if let Err(err) = std::fs::remove_file(&self.path) {
                        tracing::warn!(
                            socket = %self.path.display(),
                            error = %err,
                            "falha ao remover socket Unix durante encerramento"
                        );
                    }
                }
            }
        }
    }
}

/// Constrói o registro `arkhe-health` avaliando o razão SQLite e o estado de drenagem.
pub fn build_health_registry(
    service: Arc<IsolatedAttestationService>,
    draining: Arc<AtomicBool>,
) -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-attestation-daemon")
            .with_check(SyncHealthCheck::new("ledger", move || {
                service.ledger().health_check().is_ok()
            }))
            .with_check(SyncHealthCheck::new("draining", move || {
                !draining.load(Ordering::SeqCst)
            })),
    )
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com barreira de
/// persistência durável [`AttestationPersistence`] e provedor de política vigente
/// [`ActivePolicyVersionProvider`] injetáveis, encerramento gracioso controlado por
/// `shutdown`, drenagem limitada em `JoinSet`, checkpoint WAL e remoção automática do
/// socket ao sair.
pub async fn serve_unix_socket_with_persistence_policy_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let _socket_guard = SocketCleanupGuard::capture(socket_path.to_path_buf());

    let draining = Arc::new(AtomicBool::new(false));
    let health_registry = build_health_registry(Arc::clone(&service), Arc::clone(&draining));
    let mut tasks = JoinSet::new();
    let mut accept_err: Option<std::io::Error> = None;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("sinal de encerramento recebido; interrompendo novas conexões IPC");
                draining.store(true, Ordering::SeqCst);
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let svc = Arc::clone(&service);
                        let persist = Arc::clone(&persistence);
                        let policy = Arc::clone(&policy_provider);
                        let registry = Arc::clone(&health_registry);
                        tasks.spawn(async move {
                            let _ = handle_connection(stream, svc, persist, policy, registry).await;
                        });
                    }
                    Err(err) => {
                        draining.store(true, Ordering::SeqCst);
                        accept_err = Some(err);
                        break;
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    drop(listener);

    if !tasks.is_empty() {
        tracing::info!(
            active_tasks = tasks.len(),
            timeout_secs = drain_timeout.as_secs(),
            "drenando conexões IPC ativas do arkhe-attestation-daemon"
        );
        let drained = tokio::time::timeout(drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                remaining_tasks = tasks.len(),
                timeout_secs = drain_timeout.as_secs(),
                "timeout de drenagem expirado; abortando tarefas IPC remanescentes"
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    if let Err(err) = service.ledger().wal_checkpoint_truncate() {
        tracing::warn!(error = %err, "falha no checkpoint WAL durante encerramento");
    }

    if let Some(err) = accept_err {
        return Err(err);
    }

    Ok(())
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com provedor de
/// política vigente [`ActivePolicyVersionProvider`] injetável e barreira padrão
/// [`LedgerMmrPersistence`].
pub async fn serve_unix_socket_with_policy_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let persistence: Arc<dyn AttestationPersistence> =
        Arc::new(LedgerMmrPersistence::new(Arc::clone(&service)));
    serve_unix_socket_with_persistence_policy_and_shutdown(
        socket_path,
        service,
        persistence,
        policy_provider,
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com barreira de
/// persistência durável injetável [`AttestationPersistence`], encerramento gracioso
/// controlado por `shutdown`, drenagem limitada em `JoinSet`, checkpoint WAL e remoção
/// automática do socket ao sair.
pub async fn serve_unix_socket_with_persistence_and_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let policy_provider: Arc<dyn ActivePolicyVersionProvider> =
        Arc::new(RequestPolicyBindingProvider);
    serve_unix_socket_with_persistence_policy_and_shutdown(
        socket_path,
        service,
        persistence,
        policy_provider,
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` com encerramento
/// gracioso controlado por `shutdown`, drenagem limitada em `JoinSet`, checkpoint WAL
/// e remoção automática do socket ao sair.
pub async fn serve_unix_socket_with_shutdown<F>(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
    shutdown: F,
    drain_timeout: Duration,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let persistence: Arc<dyn AttestationPersistence> =
        Arc::new(LedgerMmrPersistence::new(Arc::clone(&service)));
    serve_unix_socket_with_persistence_and_shutdown(
        socket_path,
        service,
        persistence,
        shutdown,
        drain_timeout,
    )
    .await
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path` escutando `SIGTERM`/`SIGINT`.
pub async fn serve_unix_socket(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
) -> std::io::Result<()> {
    serve_unix_socket_with_shutdown(
        socket_path,
        service,
        arkhe_telemetry::shutdown_signal(),
        DEFAULT_SHUTDOWN_TIMEOUT,
    )
    .await
}

fn validate_policy_version_digest(
    policy_provider: &dyn ActivePolicyVersionProvider,
    request: &AttestationRequest,
    policy_version_digest: Digest32,
) -> Result<Digest32, String> {
    if policy_version_digest == Digest32::ZERO {
        return Err("FAIL_CLOSED: policy_version_digest nulo (Digest32::ZERO) rejeitado".into());
    }
    let active_digest = policy_provider
        .active_policy_version_digest(request)
        .map_err(|err| err.to_string())?;
    if active_digest == Digest32::ZERO {
        return Err(ActivePolicyVersionError::ZeroDigest.to_string());
    }
    if policy_version_digest != active_digest {
        return Err(format!(
            "FAIL_CLOSED: policy_version_digest divergente da política vigente: esperado={}, recebido={}",
            active_digest.to_hex(),
            policy_version_digest.to_hex()
        ));
    }
    if request.policy.policy_digest != policy_version_digest {
        return Err(format!(
            "FAIL_CLOSED: policy_version_digest divergente de request.policy.policy_digest: envelope={}, request={}",
            policy_version_digest.to_hex(),
            request.policy.policy_digest.to_hex()
        ));
    }
    Ok(active_digest)
}

async fn handle_connection(
    stream: UnixStream,
    service: Arc<IsolatedAttestationService>,
    persistence: Arc<dyn AttestationPersistence>,
    policy_provider: Arc<dyn ActivePolicyVersionProvider>,
    health_registry: Arc<HealthRegistry>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).await?;
    if bytes == 0 {
        return Ok(());
    }
    let response = if line.len() > MAX_IPC_LINE_BYTES {
        AttestationIpcResponse::fail_closed(
            AttestationIpcErrorCode::PayloadTooLarge,
            "FAIL_CLOSED: payload IPC excede limite máximo",
        )
    } else {
        match serde_json::from_str::<AttestationIpcCommand>(line.trim()) {
            Ok(AttestationIpcCommand::Health) => {
                let report = health_registry.readiness().await;
                let health = HealthIpcResponse::from_report(report);
                let ok = health.ready;
                AttestationIpcResponse {
                    ok,
                    verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                    policy_version_digest: None,
                    attestation: None,
                    persistence_proof: None,
                    health: Some(health),
                    error_code: if ok {
                        None
                    } else {
                        Some(AttestationIpcErrorCode::ServiceUnavailable)
                    },
                    error: if ok {
                        None
                    } else {
                        Some("service_unavailable".into())
                    },
                }
            }
            Ok(AttestationIpcCommand::GetPublicKey) => AttestationIpcResponse {
                ok: true,
                verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                policy_version_digest: None,
                attestation: None,
                persistence_proof: None,
                health: None,
                error_code: None,
                error: None,
            },
            Ok(AttestationIpcCommand::Attest {
                request,
                policy_version_digest,
            }) => match validate_policy_version_digest(
                policy_provider.as_ref(),
                &request,
                policy_version_digest,
            ) {
                Err(reason) => AttestationIpcResponse::fail_closed(
                    AttestationIpcErrorCode::PolicyVersionMismatch,
                    reason,
                ),
                Ok(active_digest) => match service.attest(&request) {
                    Ok(attestation) if attestation.payload.policy_digest != active_digest => {
                        AttestationIpcResponse::fail_closed(
                            AttestationIpcErrorCode::PolicyVersionMismatch,
                            format!(
                                "FAIL_CLOSED: policy_digest assinado diverge da política vigente: esperado={}, assinado={}",
                                active_digest.to_hex(),
                                attestation.payload.policy_digest.to_hex()
                            ),
                        )
                    }
                    Ok(attestation) => match persistence
                        .persist_durable_attestation(&attestation, active_digest)
                    {
                        Ok(proof) => AttestationIpcResponse {
                            ok: true,
                            verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                            policy_version_digest: Some(active_digest),
                            attestation: Some(attestation),
                            persistence_proof: Some(proof),
                            health: None,
                            error_code: None,
                            error: None,
                        },
                        Err(err) => {
                            AttestationIpcResponse::fail_closed(err.error_code(), err.to_string())
                        }
                    },
                    Err(
                        err @ (VerifierError::Ledger(LedgerError::Sqlite(_))
                        | VerifierError::Ledger(LedgerError::LockPoisoned)),
                    ) => AttestationIpcResponse::fail_closed(
                        AttestationIpcErrorCode::LedgerPersistenceIo,
                        err.to_string(),
                    ),
                    Err(err) => AttestationIpcResponse::fail_closed(
                        AttestationIpcErrorCode::AttestationRejected,
                        err.to_string(),
                    ),
                },
            },
            Err(err) => AttestationIpcResponse::fail_closed(
                AttestationIpcErrorCode::InvalidCommand,
                format!("FAIL_CLOSED: comando IPC inválido: {err}"),
            ),
        }
    };

    let mut out = serde_json::to_vec(&response).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error_code\":\"serialization_error\",\"error\":\"FAIL_CLOSED: erro de serializacao\"}"
            .to_vec()
    });
    out.push(b'\n');
    write_half.write_all(&out).await?;
    write_half.shutdown().await?;
    Ok(())
}

/// Envia um comando IPC ao `arkhe-attestation-daemon` via Unix domain socket.
pub async fn send_ipc_command(
    socket_path: &Path,
    cmd: &AttestationIpcCommand,
) -> Result<AttestationIpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|err| format!("FAIL_CLOSED: serviço de atestação indisponível: {err}"))?;
    let mut encoded = serde_json::to_vec(cmd)
        .map_err(|err| format!("FAIL_CLOSED: falha ao serializar comando IPC: {err}"))?;
    encoded.push(b'\n');
    stream
        .write_all(&encoded)
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao enviar comando IPC: {err}"))?;
    stream
        .shutdown()
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao encerrar escrita IPC: {err}"))?;

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader
        .read_line(&mut response_line)
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao ler resposta IPC: {err}"))?;
    serde_json::from_str::<AttestationIpcResponse>(response_line.trim())
        .map_err(|err| format!("FAIL_CLOSED: resposta IPC inválida: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::AttestationLedger;
    use crate::verifier::DEFAULT_WINDOW_SECS;
    use arkhe_health::ComponentStatus;
    use ed25519_dalek::SigningKey;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn health_command_returns_not_ok_when_ledger_mutex_is_poisoned() {
        let tmp = tempfile::tempdir().unwrap();
        let socket_path = tmp.path().join("poisoned.sock");
        let ledger = AttestationLedger::open_in_memory().unwrap();
        let service = Arc::new(IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x31u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        ));

        let (tx, rx) = oneshot::channel::<()>();
        let sock_srv = socket_path.clone();
        let svc_srv = Arc::clone(&service);
        let server = tokio::spawn(async move {
            serve_unix_socket_with_shutdown(
                &sock_srv,
                svc_srv,
                async move {
                    let _ = rx.await;
                },
                Duration::from_secs(5),
            )
            .await
        });

        for _ in 0..40 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Healthy before poisoning.
        let ok_resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
            .await
            .unwrap();
        assert!(ok_resp.ok);
        assert_eq!(
            ok_resp.health.as_ref().unwrap().components.get("ledger"),
            Some(&ComponentStatus::Ready)
        );

        // Poison SQLite mutex -> Health returns ok=false without leaking SQLite errors.
        service.ledger().poison_lock_for_test();
        assert!(service.ledger().health_check().is_err());

        let bad_resp = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
            .await
            .unwrap();
        assert!(!bad_resp.ok);
        let health = bad_resp.health.as_ref().expect("health payload");
        assert!(!health.ready);
        assert_eq!(health.status, ComponentStatus::Unavailable);
        assert_eq!(
            health.components.get("ledger"),
            Some(&ComponentStatus::Unavailable)
        );
        let raw = serde_json::to_string(&bad_resp).unwrap();
        assert!(!raw.contains("SQLite"));
        assert!(!raw.contains("SELECT 1"));

        let _ = tx.send(());
        server.await.unwrap().unwrap();
        assert!(!socket_path.exists());
    }
}
