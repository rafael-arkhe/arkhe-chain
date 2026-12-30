//! Persistência evidencial isolada: âncora JSONL (`FileAnchorStore`), sincronização de diretório
//! e ator bloqueante dedicado ao SQLite WAL (`synchronous = FULL`).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader as StdBufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use arkhe_core::{Digest32, WorkloadIdentity};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::evidential::EvidentialError;

/// Teto máximo de tamanho (16 KiB) permitido na leitura do arquivo de chave `ML-DSA-65`.
pub const MAX_MLDSA65_KEY_FILE_BYTES: usize = 16 * 1024;

/// Teto máximo de tamanho (256 bytes) permitido na leitura do arquivo de chave `Ed25519`.
pub const MAX_ED25519_KEY_FILE_BYTES: usize = 256;

static SECRET_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static RECONCILE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Sincroniza o descritor do diretório pai (`fsync`) para garantir durabilidade de arquivos
/// recém-criados ou substituídos atomicamente.
pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = File::open(dir_path)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Persiste material secreto em `path` atomicamente com permissão `0o600` desde a criação:
/// cria arquivo temporário exclusivo no mesmo diretório (`create_new(true)` + `mode(0o600)`),
/// grava os bytes, chama `sync_all`, renomeia atomicamente para `path` e executa `sync_parent_dir`.
///
/// Rejeita em modo fail-closed caso `path` já exista como symlink.
pub fn write_secret_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "FAIL_CLOSED: destino de chave '{}' não pode ser symlink",
                    path.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "FAIL_CLOSED: caminho de chave '{}' sem nome de arquivo válido",
                    path.display()
                ),
            )
        })?;

    let mut opened: Option<(PathBuf, File)> = None;
    for _ in 0..16 {
        let seq = SECRET_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{base_name}.tmp.{}.{seq}", std::process::id());
        let tmp_path = path.with_file_name(tmp_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp_path) {
            Ok(file) => {
                opened = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let (tmp_path, mut tmp_file) = opened.ok_or_else(|| {
        std::io::Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "FAIL_CLOSED: esgotadas tentativas para criar arquivo temporário 0600 de '{}'",
                path.display()
            ),
        )
    })?;

    let write_and_sync = tmp_file.write_all(bytes).and_then(|_| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(e) = write_and_sync {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    sync_parent_dir(path)?;
    Ok(())
}

/// Lê arquivo de chave privada em `path` em modo fail-closed, rejeitando:
/// - symlinks (`symlink_metadata().file_type().is_symlink()`) e arquivos não regulares;
/// - permissões excessivas em Unix (`mode & 0o077 != 0`, exigindo acesso restrito ao proprietário);
/// - arquivos cujo tamanho exceda `max_bytes` (validado antes e durante a leitura limitada).
pub fn read_secret_file_strict_0600(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let lmeta = std::fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "FAIL_CLOSED: arquivo de chave '{}' não pode ser symlink",
                path.display()
            ),
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "FAIL_CLOSED: caminho de chave '{}' deve ser arquivo regular",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = lmeta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "FAIL_CLOSED: permissões excessivas ({mode:#o}) no arquivo de chave '{}'; exigido 0o600",
                    path.display()
                ),
            ));
        }
    }
    if lmeta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "FAIL_CLOSED: arquivo de chave '{}' excede o teto permitido de {max_bytes} bytes ({} bytes)",
                path.display(),
                lmeta.len()
            ),
        ));
    }

    let file = File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "FAIL_CLOSED: descritor aberto de chave '{}' não é arquivo regular",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "FAIL_CLOSED: alteração concorrente detectada (TOCTOU) ao abrir arquivo de chave '{}'",
                    path.display()
                ),
            ));
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "FAIL_CLOSED: permissões excessivas ({mode:#o}) no descritor de chave '{}'; exigido 0o600",
                    path.display()
                ),
            ));
        }
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "FAIL_CLOSED: arquivo de chave '{}' excede o teto permitido de {max_bytes} bytes ({} bytes)",
                path.display(),
                fmeta.len()
            ),
        ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(fmeta.len()).unwrap_or(0).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "FAIL_CLOSED: leitura do arquivo de chave '{}' excedeu o teto permitido de {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Contrato de persistência de âncora executada obrigatoriamente antes do commit no SQLite WAL.
pub trait AnchorPersistence: Send + Sync {
    /// Persiste a âncora criptográfica para `(record_hash, mmr_root, leaf_index)` antes do WAL.
    fn persist_anchor(
        &self,
        record_hash: Digest32,
        mmr_root: Digest32,
        leaf_index: usize,
    ) -> Result<String, String>;

    /// Reconcilia registros de âncora órfãos na inicialização contra o total de folhas
    /// efetivamente comprometidas no SQLite WAL.
    fn reconcile_with_wal_tip(&self, _committed_leaf_count: usize) -> Result<usize, String> {
        Ok(0)
    }
}

/// Linha JSONL tipada persistida pelo [`FileAnchorStore`], preservando o layout
/// exato do contrato histórico sem alocação intermediária de `serde_json::Value`.
#[derive(Debug, Serialize)]
struct AnchorRecordLine<'a> {
    record_hash: &'a str,
    mmr_root: &'a str,
    leaf_index: usize,
    anchor_ref: &'a str,
}

/// Linha JSONL deserializada em modo estrito F0.1 (`#[serde(deny_unknown_fields)]`)
/// para reconciliação fail-closed em [`FileAnchorStore::reconcile_with_wal_tip`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorRecordLineOwned {
    record_hash: String,
    mmr_root: String,
    leaf_index: u64,
    anchor_ref: String,
}

/// Persistência de âncora em arquivo dedicado fora do banco SQLite WAL.
#[derive(Debug)]
pub struct FileAnchorStore {
    path: PathBuf,
    cached_file: Mutex<Option<File>>,
}

impl FileAnchorStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cached_file: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Invalida o descritor de arquivo em cache (por exemplo, após rotação,
    /// reconciliação ou erro de I/O), forçando reabertura na próxima persistência.
    pub fn invalidate_handle(&self) {
        match self.cached_file.lock() {
            Ok(mut guard) => {
                *guard = None;
            }
            Err(poisoned) => {
                *poisoned.into_inner() = None;
            }
        }
    }
}

impl AnchorPersistence for FileAnchorStore {
    fn persist_anchor(
        &self,
        record_hash: Digest32,
        mmr_root: Digest32,
        leaf_index: usize,
    ) -> Result<String, String> {
        let record_hash_hex = record_hash.to_hex();
        let mmr_root_hex = mmr_root.to_hex();
        let anchor_ref = format!(
            "file-anchor:{}:{}:{}",
            self.path.display(),
            leaf_index,
            mmr_root_hex
        );
        let record = AnchorRecordLine {
            record_hash: &record_hash_hex,
            mmr_root: &mmr_root_hex,
            leaf_index,
            anchor_ref: &anchor_ref,
        };
        let mut buf = Vec::with_capacity(256 + anchor_ref.len());
        serde_json::to_writer(&mut buf, &record)
            .map_err(|e| format!("falha ao serializar registro de âncora: {e}"))?;
        buf.push(b'\n');

        let mut guard = self
            .cached_file
            .lock()
            .map_err(|_| "lock do arquivo de âncora envenenado".to_string())?;

        let mut created_now = false;
        if guard.is_none() {
            if let Some(parent) = self.path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "falha ao criar diretório de âncora '{}': {e}",
                            parent.display()
                        )
                    })?;
                }
            }
            let existed = self.path.exists();
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let opened = options
                .open(&self.path)
                .map_err(|e| format!("falha ao abrir âncora '{}': {e}", self.path.display()))?;
            *guard = Some(opened);
            created_now = !existed;
        }

        let write_res = {
            let file = guard
                .as_mut()
                .expect("arquivo de âncora inicializado acima");
            file.write_all(&buf).and_then(|_| file.sync_data())
        };
        if let Err(e) = write_res {
            *guard = None;
            return Err(format!(
                "falha ao gravar âncora '{}': {e}",
                self.path.display()
            ));
        }

        if created_now {
            if let Err(e) = sync_parent_dir(&self.path) {
                *guard = None;
                return Err(format!(
                    "falha ao sincronizar diretório pai da âncora '{}': {e}",
                    self.path.display()
                ));
            }
        }
        Ok(anchor_ref)
    }

    fn reconcile_with_wal_tip(&self, committed_leaf_count: usize) -> Result<usize, String> {
        // Fecha qualquer descritor em cache antes de ler ou substituir atomicamente o arquivo.
        self.invalidate_handle();

        if !self.path.exists() || self.path.is_dir() {
            return Ok(0);
        }
        let file = File::open(&self.path).map_err(|e| {
            format!(
                "falha ao abrir arquivo de âncora '{}' para reconciliação: {e}",
                self.path.display()
            )
        })?;
        let raw_lines: Vec<String> = StdBufReader::new(file)
            .lines()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                format!(
                    "falha ao ler arquivo de âncora '{}': {e}",
                    self.path.display()
                )
            })?;

        let non_empty: Vec<&str> = raw_lines
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect();
        let total = non_empty.len();

        let mut retained: Vec<&str> = Vec::with_capacity(total);
        let mut reconciled_orphans: usize = 0;

        for (idx, line) in non_empty.iter().enumerate() {
            match serde_json::from_str::<AnchorRecordLineOwned>(line) {
                Ok(record) => {
                    if record.record_hash.trim().is_empty()
                        || record.mmr_root.trim().is_empty()
                        || record.anchor_ref.trim().is_empty()
                        || record.anchor_ref == "PENDING_ANCHOR"
                    {
                        return Err(format!(
                            "registro de âncora inválido na linha {} de '{}' (fail-closed)",
                            idx + 1,
                            self.path.display()
                        ));
                    }
                    let leaf_idx = usize::try_from(record.leaf_index).map_err(|_| {
                        format!(
                            "leaf_index fora de faixa ({}) na linha {} de '{}' (fail-closed)",
                            record.leaf_index,
                            idx + 1,
                            self.path.display()
                        )
                    })?;
                    if leaf_idx < committed_leaf_count {
                        retained.push(line);
                    } else {
                        reconciled_orphans = reconciled_orphans.saturating_add(1);
                    }
                }
                Err(err) => {
                    if idx + 1 == total && err.is_eof() {
                        reconciled_orphans = reconciled_orphans.saturating_add(1);
                    } else {
                        return Err(format!(
                            "registro de âncora corrompido ou fora do esquema F0.1 na linha {} de '{}' (fail-closed): {err}",
                            idx + 1,
                            self.path.display()
                        ));
                    }
                }
            }
        }

        if reconciled_orphans > 0 {
            let base_name = self
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .ok_or_else(|| {
                    format!(
                        "FAIL_CLOSED: caminho de âncora '{}' sem nome de arquivo válido",
                        self.path.display()
                    )
                })?;

            let mut opened: Option<(PathBuf, File)> = None;
            for _ in 0..16 {
                let seq = RECONCILE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                let tmp_name = format!(".{base_name}.reconcile.{}.{seq}.tmp", std::process::id());
                let tmp_path = self.path.with_file_name(tmp_name);
                let mut tmp_options = OpenOptions::new();
                tmp_options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    tmp_options.mode(0o600);
                }
                match tmp_options.open(&tmp_path) {
                    Ok(file) => {
                        opened = Some((tmp_path, file));
                        break;
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(format!(
                            "falha ao criar arquivo temporário de reconciliação '{}': {e}",
                            tmp_path.display()
                        ));
                    }
                }
            }

            let (tmp_path, mut tmp_file) = opened.ok_or_else(|| {
                format!(
                    "FAIL_CLOSED: esgotadas tentativas para criar arquivo temporário de reconciliação de '{}'",
                    self.path.display()
                )
            })?;

            let write_and_sync = (|| -> Result<(), std::io::Error> {
                for line in &retained {
                    tmp_file.write_all(line.as_bytes())?;
                    tmp_file.write_all(b"\n")?;
                }
                tmp_file.sync_all()
            })();
            drop(tmp_file);
            if let Err(e) = write_and_sync {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!(
                    "falha ao gravar/sincronizar arquivo temporário de reconciliação '{}': {e}",
                    tmp_path.display()
                ));
            }
            std::fs::rename(&tmp_path, &self.path).map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                format!(
                    "falha ao substituir atomicamente arquivo de âncora '{}': {e}",
                    self.path.display()
                )
            })?;
            self.invalidate_handle();
            sync_parent_dir(&self.path).map_err(|e| {
                format!(
                    "falha ao sincronizar diretório pai após reconciliação de '{}': {e}",
                    self.path.display()
                )
            })?;
        }

        Ok(reconciled_orphans)
    }
}

pub(crate) struct PersistAppendPayload {
    pub(crate) record_hash: Digest32,
    pub(crate) record_hex: String,
    pub(crate) envelope_json: String,
    pub(crate) workload_identity_json: String,
    pub(crate) next_mmr_root: Digest32,
    pub(crate) mmr_root_hex: String,
    pub(crate) next_leaf_index: usize,
}

pub(crate) type PersistedMetaResult =
    Result<(Digest32, usize, String, WorkloadIdentity), EvidentialError>;

enum PersistenceActorCommand {
    PersistAppend {
        payload: PersistAppendPayload,
        reply: oneshot::Sender<Result<String, EvidentialError>>,
    },
    LoadPersistedMeta {
        record_hash: Digest32,
        reply: oneshot::Sender<PersistedMetaResult>,
    },
    HealthCheck {
        reply: oneshot::Sender<Result<(), EvidentialError>>,
    },
    WalCheckpointTruncate {
        reply: oneshot::Sender<Result<(), EvidentialError>>,
    },
}

/// Actor dedicado em thread bloqueante proprietário exclusivo da conexão SQLite WAL e da
/// ancoragem síncrona, evitando bloqueio de workers do runtime Tokio.
pub(crate) struct EvidentialPersistenceActor {
    tx: Option<mpsc::SyncSender<PersistenceActorCommand>>,
    handle: Option<std::thread::JoinHandle<()>>,
    max_in_flight: usize,
}

impl EvidentialPersistenceActor {
    pub(crate) fn spawn(
        conn: Connection,
        anchor: Arc<dyn AnchorPersistence>,
        max_in_flight: usize,
    ) -> Result<Self, EvidentialError> {
        let queue_capacity = max_in_flight.saturating_add(4);
        let (tx, rx) = mpsc::sync_channel::<PersistenceActorCommand>(queue_capacity);
        let handle = std::thread::Builder::new()
            .name("evidential-persistence".into())
            .spawn(move || {
                let mut conn = conn;
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        PersistenceActorCommand::PersistAppend { payload, reply } => {
                            let res = execute_persist_append_blocking(
                                &mut conn,
                                anchor.as_ref(),
                                payload,
                            );
                            let _ = reply.send(res);
                        }
                        PersistenceActorCommand::LoadPersistedMeta { record_hash, reply } => {
                            let res = execute_load_persisted_meta_blocking(&conn, record_hash);
                            let _ = reply.send(res);
                        }
                        PersistenceActorCommand::HealthCheck { reply } => {
                            let res = conn
                                .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                                .map(|_| ())
                                .map_err(|e| EvidentialError::WalSqlite(e.to_string()));
                            let _ = reply.send(res);
                        }
                        PersistenceActorCommand::WalCheckpointTruncate { reply } => {
                            let res = conn
                                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                                .map_err(|e| EvidentialError::WalSqlite(e.to_string()));
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|e| {
                EvidentialError::WalSqlite(format!(
                    "falha ao iniciar thread do actor de persistência evidencial: {e}"
                ))
            })?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
            max_in_flight,
        })
    }

    fn try_send(&self, cmd: PersistenceActorCommand) -> Result<(), EvidentialError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or(EvidentialError::PersistenceActorUnavailable)?;
        tx.try_send(cmd).map_err(|err| match err {
            mpsc::TrySendError::Full(_) => EvidentialError::QueueSaturated {
                max_in_flight: self.max_in_flight,
            },
            mpsc::TrySendError::Disconnected(_) => EvidentialError::PersistenceActorUnavailable,
        })
    }

    pub(crate) async fn persist_append(
        &self,
        payload: PersistAppendPayload,
    ) -> Result<String, EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.try_send(PersistenceActorCommand::PersistAppend {
            payload,
            reply: reply_tx,
        })?;
        reply_rx
            .await
            .map_err(|_| EvidentialError::PersistenceActorUnavailable)?
    }

    pub(crate) async fn load_persisted_meta(&self, record_hash: Digest32) -> PersistedMetaResult {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.try_send(PersistenceActorCommand::LoadPersistedMeta {
            record_hash,
            reply: reply_tx,
        })?;
        reply_rx
            .await
            .map_err(|_| EvidentialError::PersistenceActorUnavailable)?
    }

    pub(crate) async fn health_check(&self) -> Result<(), EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.try_send(PersistenceActorCommand::HealthCheck { reply: reply_tx })?;
        reply_rx
            .await
            .map_err(|_| EvidentialError::PersistenceActorUnavailable)?
    }

    pub(crate) async fn wal_checkpoint_truncate(&self) -> Result<(), EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.try_send(PersistenceActorCommand::WalCheckpointTruncate { reply: reply_tx })?;
        reply_rx
            .await
            .map_err(|_| EvidentialError::PersistenceActorUnavailable)?
    }
}

impl Drop for EvidentialPersistenceActor {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn execute_persist_append_blocking(
    conn: &mut Connection,
    anchor: &dyn AnchorPersistence,
    payload: PersistAppendPayload,
) -> Result<String, EvidentialError> {
    let leaf_index_i64 = i64::try_from(payload.next_leaf_index).map_err(|_| {
        EvidentialError::WalSqlite(format!(
            "overflow de leaf_index ao persistir no WAL evidencial: {}",
            payload.next_leaf_index
        ))
    })?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;

    // Estagia o registro na transação SQLite WAL antes de persistir a âncora.
    tx.execute(
        "INSERT INTO evidential_records
            (record_hash, envelope_json, workload_identity_json, mmr_root, leaf_index, anchor_ref)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            payload.record_hex,
            payload.envelope_json,
            payload.workload_identity_json,
            payload.mmr_root_hex,
            leaf_index_i64,
            "PENDING_ANCHOR",
        ],
    )
    .map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;

    // Ancoragem obrigatória ANTES do commit do WAL; qualquer falha provoca rollback atômico.
    let anchor_ref = match anchor.persist_anchor(
        payload.record_hash,
        payload.next_mmr_root,
        payload.next_leaf_index,
    ) {
        Ok(reference) => reference,
        Err(anchor_err) => {
            let _ = tx.rollback();
            return Err(EvidentialError::AnchorPersistenceFailed(anchor_err));
        }
    };

    if anchor_ref.trim().is_empty() || anchor_ref.trim() == "PENDING_ANCHOR" {
        let _ = tx.rollback();
        return Err(EvidentialError::WalSqlite(format!(
            "anchor_ref inválido ou pendente retornado pela persistência de âncora ('{anchor_ref}')"
        )));
    }

    tx.execute(
        "UPDATE evidential_records SET anchor_ref = ?1 WHERE record_hash = ?2",
        params![anchor_ref, payload.record_hex],
    )
    .map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;

    tx.commit()
        .map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;
    Ok(anchor_ref)
}

fn execute_load_persisted_meta_blocking(
    conn: &Connection,
    record_hash: Digest32,
) -> PersistedMetaResult {
    let row: Option<(String, i64, String, String)> = conn
        .query_row(
            "SELECT mmr_root, leaf_index, anchor_ref, workload_identity_json FROM evidential_records WHERE record_hash = ?1",
            params![record_hash.to_hex()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| EvidentialError::WalSqlite(e.to_string()))?;
    let (root_hex, leaf_idx, anchor_ref, wi_json) = row.ok_or_else(|| {
        EvidentialError::WalSqlite("metadados de registro ausentes no WAL evidencial".into())
    })?;
    let root_bytes = hex::decode(root_hex)
        .map_err(|e| EvidentialError::WalSqlite(format!("mmr_root hex inválido: {e}")))?;
    let root_arr: [u8; 32] = root_bytes
        .try_into()
        .map_err(|_| EvidentialError::WalSqlite("mmr_root deve ter 32 bytes".into()))?;
    if anchor_ref.trim().is_empty() || anchor_ref.trim() == "PENDING_ANCHOR" {
        return Err(EvidentialError::WalSqlite(format!(
            "anchor_ref inválido ou pendente no WAL evidencial ('{anchor_ref}')"
        )));
    }
    let workload_identity: WorkloadIdentity = serde_json::from_str(&wi_json).map_err(|e| {
        EvidentialError::WalSqlite(format!("WorkloadIdentity corrompida no WAL: {e}"))
    })?;
    workload_identity
        .validate()
        .map_err(|e| EvidentialError::InvalidWorkloadIdentity(e.to_string()))?;
    let leaf_index = usize::try_from(leaf_idx).map_err(|_| {
        EvidentialError::WalSqlite(format!("leaf_index inválido no WAL evidencial: {leaf_idx}"))
    })?;
    Ok((
        Digest32(root_arr),
        leaf_index,
        anchor_ref,
        workload_identity,
    ))
}
