//! Motor do `arkhe-evidential-daemon`, servidor Unix `0o600` com `SO_PEERCRED` e cliente com chave fixada.

use crate::crypto::{parse_ml_dsa_65_public_key_hex, PinnedMlDsa65Verifier};
use crate::persistence::{
    AnchorAndAppendRequest, AsyncPersistenceHandle, PersistenceStageError,
    DEFAULT_PERSISTENCE_QUEUE_CAPACITY,
};
use crate::protocol::{
    AnchorCommitment, DaemonReceiptSigner, EvidenceAnchor, EvidentialError, EvidentialIpcCommand,
    EvidentialIpcResponse, EvidentialPeerCredentials, EvidentialPeerPolicy, EvidentialReceipt,
    CODE_ANCHOR_FAILED_WAL_ROLLED_BACK, CODE_ENVELOPE_REJECTED, CODE_INVALID_REQUEST, CODE_OK,
    CODE_PEER_CRED_UNAVAILABLE, CODE_PERSISTENCE_OVERLOADED, CODE_SIGNING_FAILED,
    CODE_UNAUTHORIZED_PEER_PID, CODE_UNAUTHORIZED_PEER_UID, CODE_WAL_PERSIST_FAILED,
    CODE_WRITE_BACKPRESSURE,
};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_safety_transport::{bind_restricted_unix_listener, read_peer_credentials};
use arkhe_wormgraph::WormGraph;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{watch, Mutex, Semaphore};

/// Limite padrão de escritas concorrentes pendentes antes de rejeitar em modo fail-closed.
pub const DEFAULT_MAX_PENDING_WRITES: usize = 16;

/// Motor evidencial isolado envolvendo `arkhe_wormgraph::WormGraph` com WAL durável,
/// assinatura `ML-DSA-65` fixada e ordenação estrita âncora-antes-do-WAL executados
/// fora das worker threads Tokio pelo actor dedicado de persistência.
pub struct EvidentialDaemonEngine {
    graph: WormGraph,
    persistence: AsyncPersistenceHandle,
    peer_policy: EvidentialPeerPolicy,
    receipts: Mutex<HashMap<Digest32, EvidentialReceipt>>,
    append_gate: Mutex<()>,
    max_pending_writes: usize,
    write_semaphore: Arc<Semaphore>,
}

impl EvidentialDaemonEngine {
    /// Abre o motor evidencial com o limite padrão de escritas pendentes (`DEFAULT_MAX_PENDING_WRITES`),
    /// valida a chave fixada da âncora e realiza replay do WAL no `WormGraph`.
    pub async fn open(
        wal_path: &Path,
        peer_policy: EvidentialPeerPolicy,
        signer: Arc<dyn DaemonReceiptSigner>,
        anchor: Arc<dyn EvidenceAnchor>,
        pinned_anchor_pk_hex: String,
    ) -> Result<Self, EvidentialError> {
        Self::open_with_limits(
            wal_path,
            peer_policy,
            signer,
            anchor,
            pinned_anchor_pk_hex,
            DEFAULT_MAX_PENDING_WRITES,
            DEFAULT_PERSISTENCE_QUEUE_CAPACITY,
        )
        .await
    }

    /// Abre o motor evidencial configurando a capacidade da fila limitada do actor de persistência.
    pub async fn open_with_queue_capacity(
        wal_path: &Path,
        peer_policy: EvidentialPeerPolicy,
        signer: Arc<dyn DaemonReceiptSigner>,
        anchor: Arc<dyn EvidenceAnchor>,
        pinned_anchor_pk_hex: String,
        persistence_queue_capacity: usize,
    ) -> Result<Self, EvidentialError> {
        Self::open_with_limits(
            wal_path,
            peer_policy,
            signer,
            anchor,
            pinned_anchor_pk_hex,
            DEFAULT_MAX_PENDING_WRITES,
            persistence_queue_capacity,
        )
        .await
    }

    /// Abre o motor evidencial com limite explícito de escritas pendentes (`max_pending_writes >= 1`).
    pub async fn open_with_max_pending_writes(
        wal_path: &Path,
        peer_policy: EvidentialPeerPolicy,
        signer: Arc<dyn DaemonReceiptSigner>,
        anchor: Arc<dyn EvidenceAnchor>,
        pinned_anchor_pk_hex: String,
        max_pending_writes: usize,
    ) -> Result<Self, EvidentialError> {
        Self::open_with_limits(
            wal_path,
            peer_policy,
            signer,
            anchor,
            pinned_anchor_pk_hex,
            max_pending_writes,
            DEFAULT_PERSISTENCE_QUEUE_CAPACITY,
        )
        .await
    }

    async fn open_with_limits(
        wal_path: &Path,
        peer_policy: EvidentialPeerPolicy,
        signer: Arc<dyn DaemonReceiptSigner>,
        anchor: Arc<dyn EvidenceAnchor>,
        pinned_anchor_pk_hex: String,
        max_pending_writes: usize,
        persistence_queue_capacity: usize,
    ) -> Result<Self, EvidentialError> {
        if max_pending_writes == 0 {
            return Err(EvidentialError::Protocol(
                "max_pending_writes deve ser >= 1 (fail-closed)".into(),
            ));
        }
        let _ = parse_ml_dsa_65_public_key_hex(&pinned_anchor_pk_hex)?;
        let (persistence, entries) = AsyncPersistenceHandle::spawn_with_capacity(
            wal_path,
            anchor,
            signer,
            pinned_anchor_pk_hex,
            persistence_queue_capacity,
        )
        .await?;
        let graph = WormGraph::new();
        let mut receipts = HashMap::new();

        for entry in entries {
            graph
                .append_verified(entry.envelope.clone())
                .await
                .map_err(|e| {
                    EvidentialError::Wal(format!("falha no replay do WAL no WormGraph: {e}"))
                })?;
            receipts.insert(entry.envelope.record_hash, entry.receipt);
        }

        Ok(Self {
            graph,
            persistence,
            peer_policy,
            receipts: Mutex::new(receipts),
            append_gate: Mutex::new(()),
            max_pending_writes,
            write_semaphore: Arc::new(Semaphore::new(max_pending_writes)),
        })
    }

    /// Retorna o limite configurado de escritas pendentes antes de aplicar contrapressão fail-closed.
    pub fn max_pending_writes(&self) -> usize {
        self.max_pending_writes
    }

    /// Retorna quantas varreduras completas do WAL ocorreram desde a abertura do motor.
    pub fn wal_full_scan_count(&self) -> u64 {
        self.persistence.wal_full_scan_count()
    }

    /// Sonda a acessibilidade do SQLite WAL e o estado do ledger de ancoragem.
    pub async fn probe_storage_health(&self) -> Result<(), EvidentialError> {
        self.persistence.probe_storage_health().await
    }

    async fn snapshot_meta(&self) -> (String, usize, u64) {
        let root = self.graph.mmr_root().await.to_hex();
        let mmr_len = self.graph.mmr_len().await;
        let wal_len = self.persistence.wal_len();
        (root, mmr_len, wal_len)
    }

    fn error_response(
        code: &str,
        creds: Option<EvidentialPeerCredentials>,
        mmr_root_hex: String,
        mmr_len: usize,
        wal_len: u64,
        msg: impl Into<String>,
    ) -> EvidentialIpcResponse {
        EvidentialIpcResponse {
            ok: false,
            code: code.to_string(),
            peer_uid: creds.map(|c| c.uid),
            peer_pid: creds.and_then(|c| c.pid),
            mmr_root_hex,
            mmr_len,
            wal_len,
            envelope: None,
            receipt: None,
            error: Some(msg.into()),
        }
    }

    async fn validate_prospective_envelope(
        &self,
        envelope: &EvidenceEnvelope,
    ) -> Result<Option<EvidentialReceipt>, String> {
        if envelope.kind.trim().is_empty() {
            return Err("envelope kind cannot be empty".into());
        }
        if envelope.record_hash == Digest32::ZERO {
            return Err("envelope record_hash cannot be zero".into());
        }
        if envelope.payload_digest == Digest32::ZERO {
            return Err("envelope payload_digest cannot be zero".into());
        }
        let expected_hash = WormGraph::compute_record_hash(envelope);
        if envelope.record_hash != expected_hash {
            return Err("envelope record_hash does not match canonical digest".into());
        }
        let mut seen_parents = HashSet::with_capacity(envelope.causal_parents.len());
        for parent in &envelope.causal_parents {
            if *parent == Digest32::ZERO {
                return Err("causal parent cannot be zero".into());
            }
            if *parent == envelope.record_hash {
                return Err("envelope cannot reference itself as causal parent".into());
            }
            if !seen_parents.insert(*parent) {
                return Err("duplicate causal parent in envelope".into());
            }
        }
        if let Some(existing) = self.graph.get(envelope.record_hash).await? {
            if &existing != envelope {
                return Err("same record_hash bound to different envelope".into());
            }
            let receipt = self
                .receipts
                .lock()
                .await
                .get(&envelope.record_hash)
                .cloned();
            return Ok(receipt);
        }
        for parent in &envelope.causal_parents {
            if self.graph.get(*parent).await?.is_none() {
                return Err(format!(
                    "missing causal parent {} in WormGraph",
                    parent.to_hex()
                ));
            }
        }
        Ok(None)
    }

    async fn compute_prospective_mmr(
        &self,
        new_record_hash: Digest32,
    ) -> Result<(Digest32, u64), String> {
        let (leaf_count, peaks) = self.graph.mmr_peaks_snapshot().await;
        let snapshot =
            arkhe_wormgraph::regenerate::advance_peaks(leaf_count, &peaks, new_record_hash)
                .map_err(|status| {
                    format!("falha ao avançar picos MMR prospectivos (fail-closed): {status:?}")
                })?;
        Ok((snapshot.root, snapshot.leaf_count))
    }

    pub async fn handle_command(
        &self,
        creds: EvidentialPeerCredentials,
        cmd: EvidentialIpcCommand,
    ) -> EvidentialIpcResponse {
        if let Err(err) = self.peer_policy.authorize(creds) {
            let (root, mmr_len, wal_len) = self.snapshot_meta().await;
            let code = match err {
                EvidentialError::UnauthorizedPeerUid { .. } => CODE_UNAUTHORIZED_PEER_UID,
                EvidentialError::UnauthorizedPeerPid { .. } => CODE_UNAUTHORIZED_PEER_PID,
                _ => CODE_PEER_CRED_UNAVAILABLE,
            };
            return Self::error_response(
                code,
                Some(creds),
                root,
                mmr_len,
                wal_len,
                err.to_string(),
            );
        }

        match cmd {
            EvidentialIpcCommand::Status | EvidentialIpcCommand::Health => {
                let (mmr_root_hex, mmr_len, wal_len) = self.snapshot_meta().await;
                EvidentialIpcResponse {
                    ok: true,
                    code: CODE_OK.into(),
                    peer_uid: Some(creds.uid),
                    peer_pid: creds.pid,
                    mmr_root_hex,
                    mmr_len,
                    wal_len,
                    envelope: None,
                    receipt: None,
                    error: None,
                }
            }
            EvidentialIpcCommand::GetEvidence { record_hash_hex } => {
                let (mmr_root_hex, mmr_len, wal_len) = self.snapshot_meta().await;
                let parsed = hex::decode(record_hash_hex.trim())
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .map(Digest32);
                let Some(record_hash) = parsed else {
                    return Self::error_response(
                        CODE_INVALID_REQUEST,
                        Some(creds),
                        mmr_root_hex,
                        mmr_len,
                        wal_len,
                        "record_hash_hex inválido (esperado 64 caracteres hexadecimais)",
                    );
                };
                match self.graph.get(record_hash).await {
                    Ok(envelope) => {
                        let receipt = if envelope.is_some() {
                            self.receipts.lock().await.get(&record_hash).cloned()
                        } else {
                            None
                        };
                        EvidentialIpcResponse {
                            ok: true,
                            code: CODE_OK.into(),
                            peer_uid: Some(creds.uid),
                            peer_pid: creds.pid,
                            mmr_root_hex,
                            mmr_len,
                            wal_len,
                            envelope,
                            receipt,
                            error: None,
                        }
                    }
                    Err(e) => Self::error_response(
                        CODE_ENVELOPE_REJECTED,
                        Some(creds),
                        mmr_root_hex,
                        mmr_len,
                        wal_len,
                        e,
                    ),
                }
            }
            EvidentialIpcCommand::AppendEvidence { envelope } => {
                let _write_permit = match self.write_semaphore.try_acquire() {
                    Ok(permit) => permit,
                    Err(_) => {
                        let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                        return Self::error_response(
                            CODE_WRITE_BACKPRESSURE,
                            Some(creds),
                            root,
                            mmr_len,
                            wal_len,
                            format!(
                                "limite de escritas pendentes ({}) excedido (fail-closed)",
                                self.max_pending_writes
                            ),
                        );
                    }
                };
                let _append_guard = self.append_gate.lock().await;

                match self.validate_prospective_envelope(&envelope).await {
                    Ok(Some(existing_receipt)) => {
                        let (mmr_root_hex, mmr_len, wal_len) = self.snapshot_meta().await;
                        return EvidentialIpcResponse {
                            ok: true,
                            code: CODE_OK.into(),
                            peer_uid: Some(creds.uid),
                            peer_pid: creds.pid,
                            mmr_root_hex,
                            mmr_len,
                            wal_len,
                            envelope: Some(envelope),
                            receipt: Some(existing_receipt),
                            error: None,
                        };
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                        return Self::error_response(
                            CODE_ENVELOPE_REJECTED,
                            Some(creds),
                            root,
                            mmr_len,
                            wal_len,
                            e,
                        );
                    }
                }

                // 1. Calcula o compromisso MMR prospectivo SEM mutar WormGraph nem WAL.
                let (prospective_mmr_root, prospective_leaf_count) =
                    match self.compute_prospective_mmr(envelope.record_hash).await {
                        Ok(prospective) => prospective,
                        Err(err) => {
                            let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                            return Self::error_response(
                                CODE_ENVELOPE_REJECTED,
                                Some(creds),
                                root,
                                mmr_len,
                                wal_len,
                                err,
                            );
                        }
                    };
                let wal_sequence = self.persistence.wal_len().saturating_add(1);
                let commitment = AnchorCommitment {
                    record_hash: envelope.record_hash,
                    prospective_mmr_root,
                    prospective_leaf_count,
                    wal_sequence,
                };

                // 2-4. Offload de ancoragem + verificação + assinatura ML-DSA-65 + commit SQLite WAL
                // para a thread dedicada do actor de persistência (sem bloquear worker threads Tokio).
                let outcome = match self
                    .persistence
                    .anchor_and_append(AnchorAndAppendRequest {
                        commitment,
                        envelope: envelope.clone(),
                    })
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        let code = match &err {
                            PersistenceStageError::Overloaded { .. } => CODE_PERSISTENCE_OVERLOADED,
                            PersistenceStageError::AnchorFailed(_) => {
                                CODE_ANCHOR_FAILED_WAL_ROLLED_BACK
                            }
                            PersistenceStageError::SigningFailed(_) => CODE_SIGNING_FAILED,
                            PersistenceStageError::WalPersistFailed(_)
                            | PersistenceStageError::Unavailable(_) => CODE_WAL_PERSIST_FAILED,
                        };
                        let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                        return Self::error_response(
                            code,
                            Some(creds),
                            root,
                            mmr_len,
                            wal_len,
                            err.to_string(),
                        );
                    }
                };
                let receipt = outcome.receipt;

                // 5. Efetiva no WormGraph em memória (já validado e persistido no WAL).
                if let Err(err) = self.graph.append_verified(envelope.clone()).await {
                    let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                    return Self::error_response(
                        CODE_ENVELOPE_REJECTED,
                        Some(creds),
                        root,
                        mmr_len,
                        wal_len,
                        err,
                    );
                }
                self.receipts
                    .lock()
                    .await
                    .insert(envelope.record_hash, receipt.clone());

                let (mmr_root_hex, mmr_len, wal_len) = self.snapshot_meta().await;
                EvidentialIpcResponse {
                    ok: true,
                    code: CODE_OK.into(),
                    peer_uid: Some(creds.uid),
                    peer_pid: creds.pid,
                    mmr_root_hex,
                    mmr_len,
                    wal_len,
                    envelope: Some(envelope),
                    receipt: Some(receipt),
                    error: None,
                }
            }
        }
    }
}

/// Timeout padrão de leitura/ociosidade por conexão no socket Unix evidencial.
pub const DEFAULT_IPC_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Alias compatível para timeout padrão de leitura por peer.
pub const DEFAULT_PEER_READ_TIMEOUT: Duration = DEFAULT_IPC_READ_TIMEOUT;

/// Timeout padrão de drenagem de conexões em andamento no encerramento gracioso.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Limite máximo de bytes por linha JSON (NDJSON) no transporte Unix IPC do daemon evidencial.
pub const MAX_EVIDENTIAL_IPC_LINE_BYTES: usize = 256 * 1024;

/// Timeout padrão de conexão, escrita e leitura IPC no `EvidentialDaemonClient`.
pub const DEFAULT_CLIENT_IPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Lê uma única linha delimitada por `\n` de um leitor Unix IPC com limite estrito de bytes
/// (`max_bytes`) e timeout determinístico (`timeout`), retornando `Ok(None)` em EOF limpo.
pub async fn read_bounded_ipc_line<R>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> std::io::Result<Option<String>>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let read_res = tokio::time::timeout(timeout, async {
        let mut limited = AsyncReadExt::take(reader, limit);
        limited.read_until(b'\n', &mut buf).await
    })
    .await;

    let bytes_read = match read_res {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("timeout de leitura IPC após {timeout:?} (fail-closed)"),
            ));
        }
    };

    if bytes_read == 0 {
        return Ok(None);
    }

    let ended_with_newline = buf.last() == Some(&b'\n');
    if buf.len() > max_bytes && !(buf.len() == max_bytes.saturating_add(1) && ended_with_newline) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "linha IPC excedeu o limite máximo de {max_bytes} bytes sem terminador '\\n' (fail-closed)"
            ),
        ));
    }

    if ended_with_newline {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }

    let line = String::from_utf8(buf).map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("linha IPC contém UTF-8 inválido: {err}"),
        )
    })?;

    Ok(Some(line))
}

/// Inicia o servidor de socket Unix restrito (`0o600`) com autenticação `SO_PEERCRED`.
pub async fn serve_unix_socket(
    socket_path: &Path,
    engine: Arc<EvidentialDaemonEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
    read_timeout: std::time::Duration,
    drain_timeout: std::time::Duration,
) -> Result<tokio::task::JoinHandle<()>, EvidentialError> {
    let listener = bind_restricted_unix_listener(socket_path)
        .map_err(|e| EvidentialError::Io(e.to_string()))?;
    let sock_cleanup = socket_path.to_path_buf();

    let handle = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let eng = Arc::clone(&engine);
                            let peer_shutdown = shutdown_rx.clone();
                            tasks.spawn(async move {
                                handle_connection(stream, eng, peer_shutdown, read_timeout).await;
                            });
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "erro ao aceitar conexão no socket evidencial");
                        }
                    }
                }
            }
        }
        drop(listener);
        let _ = tokio::time::timeout(drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        let _ = std::fs::remove_file(&sock_cleanup);
    });

    Ok(handle)
}

async fn handle_connection(
    stream: UnixStream,
    engine: Arc<EvidentialDaemonEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
    read_timeout: std::time::Duration,
) {
    let peer_creds = match read_peer_credentials(&stream) {
        Ok(c) => EvidentialPeerCredentials {
            uid: c.uid,
            gid: c.gid,
            pid: c.pid,
        },
        Err(e) => {
            let (_, mut writer) = stream.into_split();
            let (root, mmr_len, wal_len) = engine.snapshot_meta().await;
            let resp = EvidentialDaemonEngine::error_response(
                CODE_PEER_CRED_UNAVAILABLE,
                None,
                root,
                mmr_len,
                wal_len,
                e.to_string(),
            );
            if let Ok(mut bytes) = serde_json::to_vec(&resp) {
                bytes.push(b'\n');
                let _ = tokio::time::timeout(read_timeout, async {
                    let _ = writer.write_all(&bytes).await;
                    let _ = writer.flush().await;
                })
                .await;
            }
            return;
        }
    };

    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let next_line = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = read_bounded_ipc_line(&mut reader, MAX_EVIDENTIAL_IPC_LINE_BYTES, read_timeout) => res,
        };
        let line = match next_line {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                arkhe_telemetry::record_rpc_duration("peer_read_timeout", "error", read_timeout);
                arkhe_observability::record_rpc_request(
                    "arkhe-evidential-daemon",
                    "peer_read_timeout",
                    "error",
                    read_timeout,
                );
                tracing::warn!(
                    "timeout de leitura/ociosidade no socket evidencial; encerrando peer"
                );
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                arkhe_telemetry::record_rpc_duration("peer_read_invalid", "error", Duration::ZERO);
                arkhe_observability::record_rpc_request(
                    "arkhe-evidential-daemon",
                    "peer_read_invalid",
                    "error",
                    Duration::ZERO,
                );
                tracing::warn!(
                    error = %err,
                    "linha IPC inválida ou acima do limite no socket evidencial; encerrando peer (fail-closed)"
                );
                break;
            }
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let started = std::time::Instant::now();
        let (rpc_method, response) = match serde_json::from_str::<EvidentialIpcCommand>(&line) {
            Ok(cmd) => {
                let method = match &cmd {
                    EvidentialIpcCommand::AppendEvidence { .. } => "append_evidence",
                    EvidentialIpcCommand::GetEvidence { .. } => "get_evidence",
                    EvidentialIpcCommand::Status => "status",
                    EvidentialIpcCommand::Health => "health",
                };
                (method, engine.handle_command(peer_creds, cmd).await)
            }
            Err(e) => {
                let (root, mmr_len, wal_len) = engine.snapshot_meta().await;
                (
                    "invalid_request",
                    EvidentialDaemonEngine::error_response(
                        CODE_INVALID_REQUEST,
                        Some(peer_creds),
                        root,
                        mmr_len,
                        wal_len,
                        format!("comando JSON inválido: {e}"),
                    ),
                )
            }
        };
        let mut write_ok = false;
        if let Ok(mut bytes) = serde_json::to_vec(&response) {
            bytes.push(b'\n');
            write_ok = tokio::time::timeout(read_timeout, async {
                writer.write_all(&bytes).await.is_ok() && writer.flush().await.is_ok()
            })
            .await
            .unwrap_or(false);
        }
        let elapsed = started.elapsed();
        let status = if write_ok && response.ok {
            "ok"
        } else {
            "error"
        };
        arkhe_telemetry::record_rpc_duration(rpc_method, status, elapsed);
        arkhe_observability::record_rpc_request(
            "arkhe-evidential-daemon",
            rpc_method,
            status,
            elapsed,
        );
        if !write_ok {
            break;
        }
    }
}

/// Cliente IPC que exige verificação obrigatória contra chave pública `ML-DSA-65` fixada.
pub struct EvidentialDaemonClient {
    socket_path: PathBuf,
    verifier: PinnedMlDsa65Verifier,
}

impl EvidentialDaemonClient {
    pub fn new(
        socket_path: impl AsRef<Path>,
        pinned_daemon_pk_hex: &str,
    ) -> Result<Self, EvidentialError> {
        Ok(Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            verifier: PinnedMlDsa65Verifier::from_public_key_hex(pinned_daemon_pk_hex)?,
        })
    }

    async fn send_command(
        &self,
        cmd: &EvidentialIpcCommand,
    ) -> Result<EvidentialIpcResponse, EvidentialError> {
        let mut stream = tokio::time::timeout(
            DEFAULT_CLIENT_IPC_TIMEOUT,
            UnixStream::connect(&self.socket_path),
        )
        .await
        .map_err(|_| {
            EvidentialError::Io(format!(
                "timeout ao conectar ao socket IPC após {DEFAULT_CLIENT_IPC_TIMEOUT:?} (fail-closed)"
            ))
        })?
        .map_err(|e| EvidentialError::Io(format!("falha ao conectar ao socket: {e}")))?;

        let mut encoded = serde_json::to_vec(cmd)
            .map_err(|e| EvidentialError::Protocol(format!("falha ao serializar comando: {e}")))?;
        encoded.push(b'\n');

        tokio::time::timeout(DEFAULT_CLIENT_IPC_TIMEOUT, async {
            stream
                .write_all(&encoded)
                .await
                .map_err(|e| EvidentialError::Io(format!("falha ao enviar comando: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| EvidentialError::Io(format!("falha ao dar flush no comando: {e}")))?;
            Ok::<(), EvidentialError>(())
        })
        .await
        .map_err(|_| {
            EvidentialError::Io(format!(
                "timeout ao enviar comando IPC após {DEFAULT_CLIENT_IPC_TIMEOUT:?} (fail-closed)"
            ))
        })??;

        let mut reader = BufReader::new(stream);
        let line = match read_bounded_ipc_line(
            &mut reader,
            MAX_EVIDENTIAL_IPC_LINE_BYTES,
            DEFAULT_CLIENT_IPC_TIMEOUT,
        )
        .await
        {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Err(EvidentialError::Protocol(
                    "daemon fechou a conexão sem resposta".into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(EvidentialError::Protocol(format!(
                    "falha ao ler resposta IPC: {e}"
                )));
            }
            Err(e) => {
                return Err(EvidentialError::Io(format!(
                    "falha ao ler resposta IPC: {e}"
                )));
            }
        };

        let resp: EvidentialIpcResponse = serde_json::from_str(&line)
            .map_err(|e| EvidentialError::Protocol(format!("resposta IPC JSON malformada: {e}")))?;

        if let Some(ref receipt) = resp.receipt {
            self.verifier.verify_receipt(receipt)?;
        }

        Ok(resp)
    }

    pub async fn append_evidence(
        &self,
        envelope: EvidenceEnvelope,
    ) -> Result<EvidentialIpcResponse, EvidentialError> {
        let resp = self
            .send_command(&EvidentialIpcCommand::AppendEvidence { envelope })
            .await?;
        if resp.ok && resp.receipt.is_none() {
            return Err(EvidentialError::InvalidSignature(
                "daemon retornou ok sem recibo ML-DSA-65 assinado".into(),
            ));
        }
        Ok(resp)
    }

    pub async fn get_evidence(
        &self,
        record_hash_hex: &str,
    ) -> Result<EvidentialIpcResponse, EvidentialError> {
        self.send_command(&EvidentialIpcCommand::GetEvidence {
            record_hash_hex: record_hash_hex.to_string(),
        })
        .await
    }

    pub async fn status(&self) -> Result<EvidentialIpcResponse, EvidentialError> {
        self.send_command(&EvidentialIpcCommand::Status).await
    }

    pub async fn health(&self) -> Result<EvidentialIpcResponse, EvidentialError> {
        self.send_command(&EvidentialIpcCommand::Health).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::FileLedgerEvidenceAnchor;
    use crate::crypto::MlDsa65DaemonSigner;
    use arkhe_health::{
        axum::spawn_loopback_admin_server, AsyncHealthCheck, ComponentStatus, HealthRegistry,
        SyncHealthCheck,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    async fn http_get_readyz(addr: std::net::SocketAddr) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn evidential_daemon_readyz_checks_socket_and_wal_health() {
        let tmp = tempfile::tempdir().unwrap();
        let wal_path = tmp.path().join("evidential.wal.sqlite");
        let anchor_path = tmp.path().join("anchor.ledger.ndjson");
        let socket_path = tmp.path().join("evidential.sock");

        let daemon_signer =
            Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode([0x11u8; 32])).unwrap());
        let daemon_pk_hex = daemon_signer.public_key_hex();
        let anchor_signer = MlDsa65DaemonSigner::from_seed_hex(&hex::encode([0x22u8; 32])).unwrap();
        let anchor_pk_hex = anchor_signer.public_key_hex();
        let anchor = Arc::new(FileLedgerEvidenceAnchor::new(
            "test-anchor-readyz",
            &anchor_path,
            anchor_signer,
        ));
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(tmp.path()).unwrap().uid();
        let peer_policy = EvidentialPeerPolicy::new(vec![uid], None).unwrap();

        let engine = Arc::new(
            EvidentialDaemonEngine::open(
                &wal_path,
                peer_policy,
                daemon_signer,
                anchor,
                anchor_pk_hex,
            )
            .await
            .unwrap(),
        );

        let ready = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready);
        let engine_probe = Arc::clone(&engine);
        let registry = Arc::new(
            HealthRegistry::new("arkhe-evidential-daemon")
                .with_check(SyncHealthCheck::new("evidential_socket", move || {
                    ready_flag.load(Ordering::SeqCst)
                }))
                .with_check(AsyncHealthCheck::new("evidential_storage", move || {
                    let engine = Arc::clone(&engine_probe);
                    async move {
                        ComponentStatus::from_ready(engine.probe_storage_health().await.is_ok())
                    }
                })),
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (admin_addr, admin_handle) = spawn_loopback_admin_server(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            shutdown_rx.clone(),
        )
        .await
        .unwrap();

        // 1. Antes do bind do socket Unix, /readyz deve retornar HTTP 503.
        let (pre_status, pre_body) = http_get_readyz(admin_addr).await;
        assert_eq!(
            pre_status, 503,
            "deve iniciar 503 antes do bind: {pre_body}"
        );
        let pre_json: serde_json::Value = serde_json::from_str(&pre_body).unwrap();
        assert_eq!(pre_json["ready"], false);
        assert_eq!(pre_json["components"]["evidential_socket"], "unavailable");
        assert_eq!(pre_json["components"]["evidential_storage"], "ready");

        // 2. Após bind do socket Unix e ativação de `ready`, /readyz deve retornar HTTP 200.
        let server_handle = serve_unix_socket(
            &socket_path,
            Arc::clone(&engine),
            shutdown_rx.clone(),
            Duration::from_millis(500),
            Duration::from_millis(500),
        )
        .await
        .unwrap();
        ready.store(true, Ordering::SeqCst);

        let (ok_status, ok_body) = http_get_readyz(admin_addr).await;
        assert_eq!(ok_status, 200, "deve retornar 200 após bind: {ok_body}");
        let ok_json: serde_json::Value = serde_json::from_str(&ok_body).unwrap();
        assert_eq!(ok_json["ready"], true);
        assert_eq!(ok_json["components"]["evidential_socket"], "ready");
        assert_eq!(ok_json["components"]["evidential_storage"], "ready");

        // 3. Persiste uma evidência real (criando WAL + ledger de âncora) e confirma HTTP 200.
        let client = EvidentialDaemonClient::new(&socket_path, &daemon_pk_hex).unwrap();
        let envelope = WormGraph::build_canonical_envelope(
            "arkhe-evidential-daemon:readyz-test",
            Digest32::blake3(b"arkhe:readyz:subject\0", b"s1"),
            Digest32::blake3(b"arkhe:readyz:payload\0", b"p1"),
            None,
            vec![],
        );
        let append_resp = client.append_evidence(envelope).await.unwrap();
        assert!(append_resp.ok, "append_evidence deve suceder");

        let (post_append_status, _) = http_get_readyz(admin_addr).await;
        assert_eq!(post_append_status, 200);

        // 4. Remove o ledger de âncora -> probe_storage_health deve falhar fechado (HTTP 503)
        // sem vazar caminhos nem erros SQL no payload JSON.
        let anchor_backup = std::fs::read(&anchor_path).unwrap();
        std::fs::remove_file(&anchor_path).unwrap();
        let (anchor_err_status, anchor_err_body) = http_get_readyz(admin_addr).await;
        assert_eq!(
            anchor_err_status, 503,
            "deve retornar 503 quando o ledger de âncora está ausente: {anchor_err_body}"
        );
        let anchor_err_json: serde_json::Value = serde_json::from_str(&anchor_err_body).unwrap();
        assert_eq!(
            anchor_err_json["components"]["evidential_storage"],
            "unavailable"
        );
        assert!(
            !anchor_err_body.contains(&anchor_path.display().to_string()),
            "payload /readyz não deve vazar caminhos de arquivo"
        );

        // Restaura ledger de âncora -> HTTP 200.
        std::fs::write(&anchor_path, &anchor_backup).unwrap();
        let (restored_status, _) = http_get_readyz(admin_addr).await;
        assert_eq!(restored_status, 200);

        // 5. Remove o arquivo SQLite WAL -> probe_storage_health deve falhar fechado (HTTP 503).
        std::fs::remove_file(&wal_path).unwrap();
        let (wal_err_status, wal_err_body) = http_get_readyz(admin_addr).await;
        assert_eq!(
            wal_err_status, 503,
            "deve retornar 503 quando o arquivo SQLite WAL está ausente: {wal_err_body}"
        );
        let wal_err_json: serde_json::Value = serde_json::from_str(&wal_err_body).unwrap();
        assert_eq!(
            wal_err_json["components"]["evidential_storage"],
            "unavailable"
        );
        assert!(
            !wal_err_body.contains(&wal_path.display().to_string()),
            "payload /readyz não deve vazar caminhos do WAL"
        );

        ready.store(false, Ordering::SeqCst);
        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
        let _ = tokio::time::timeout(Duration::from_secs(2), admin_handle).await;
    }

    #[tokio::test]
    async fn ipc_rejects_oversized_line_and_client_times_out_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let wal_path = tmp.path().join("evidential.wal.sqlite");
        let anchor_path = tmp.path().join("anchor.ledger.ndjson");
        let socket_path = tmp.path().join("evidential.sock");

        let daemon_signer =
            Arc::new(MlDsa65DaemonSigner::from_seed_hex(&hex::encode([0x33u8; 32])).unwrap());
        let daemon_pk_hex = daemon_signer.public_key_hex();
        let anchor_signer = MlDsa65DaemonSigner::from_seed_hex(&hex::encode([0x44u8; 32])).unwrap();
        let anchor_pk_hex = anchor_signer.public_key_hex();
        let anchor = Arc::new(FileLedgerEvidenceAnchor::new(
            "test-anchor-ipc-bounds",
            &anchor_path,
            anchor_signer,
        ));
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(tmp.path()).unwrap().uid();
        let peer_policy = EvidentialPeerPolicy::new(vec![uid], None).unwrap();

        let engine = Arc::new(
            EvidentialDaemonEngine::open(
                &wal_path,
                peer_policy,
                daemon_signer,
                anchor,
                anchor_pk_hex,
            )
            .await
            .unwrap(),
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_handle = serve_unix_socket(
            &socket_path,
            Arc::clone(&engine),
            shutdown_rx.clone(),
            Duration::from_secs(5),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        // 1. Servidor: fluxo contínuo > MAX_EVIDENTIAL_IPC_LINE_BYTES sem '\n' deve ser rejeitado
        //    e encerrado em modo fail-closed imediatamente (bem antes do read_timeout de 5s), sem OOM.
        let mut attacker = UnixStream::connect(&socket_path).await.unwrap();
        let chunk = vec![b'A'; 16 * 1024];
        let target_bytes = MAX_EVIDENTIAL_IPC_LINE_BYTES + 64 * 1024;
        let mut sent = 0usize;
        let mut write_failed_early = false;
        while sent < target_bytes {
            match tokio::time::timeout(Duration::from_secs(1), attacker.write_all(&chunk)).await {
                Ok(Ok(())) => sent += chunk.len(),
                Ok(Err(_)) => {
                    write_failed_early = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if !write_failed_early {
            let mut probe = [0u8; 64];
            let close_res = tokio::time::timeout(Duration::from_secs(1), attacker.read(&mut probe))
                .await
                .expect(
                    "servidor deve encerrar conexão oversized fail-closed antes do read_timeout",
                );
            match close_res {
                Ok(0) | Err(_) => {}
                Ok(n) => panic!(
                    "servidor não deve aceitar payload oversized; recebeu {n} bytes inesperados"
                ),
            }
        }
        drop(attacker);

        // Cliente legítimo seguinte deve continuar sendo atendido normalmente.
        let legit_client = EvidentialDaemonClient::new(&socket_path, &daemon_pk_hex).unwrap();
        let status_resp = tokio::time::timeout(Duration::from_secs(2), legit_client.status())
            .await
            .expect("cliente legítimo não deve expirar após peer oversized")
            .expect("cliente legítimo deve receber status válido");
        assert!(
            status_resp.ok,
            "status após rejeição oversized deve retornar ok"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;

        // 2. Cliente: listener Unix mock ocioso (aceita e não responde) deve expirar com erro
        //    determinístico de timeout dentro de DEFAULT_CLIENT_IPC_TIMEOUT.
        let idle_socket_path = tmp.path().join("idle-mock.sock");
        let idle_listener = tokio::net::UnixListener::bind(&idle_socket_path).unwrap();
        let (idle_stop_tx, mut idle_stop_rx) = watch::channel(false);
        let idle_task = tokio::spawn(async move {
            if let Ok((_stream, _)) = idle_listener.accept().await {
                let _ = idle_stop_rx.changed().await;
            }
        });

        let idle_client = EvidentialDaemonClient::new(&idle_socket_path, &daemon_pk_hex).unwrap();
        let started = std::time::Instant::now();
        let idle_res = tokio::time::timeout(
            DEFAULT_CLIENT_IPC_TIMEOUT + Duration::from_secs(2),
            idle_client.send_command(&EvidentialIpcCommand::Status),
        )
        .await
        .expect("EvidentialDaemonClient::send_command deve falhar por timeout próprio, sem travar");
        let elapsed = started.elapsed();
        let idle_err = idle_res.expect_err("listener ocioso deve falhar por timeout");
        let idle_err_msg = idle_err.to_string().to_lowercase();
        assert!(
            idle_err_msg.contains("timeout"),
            "erro de listener ocioso deve indicar timeout explicitamente: {idle_err}"
        );
        assert!(
            elapsed <= DEFAULT_CLIENT_IPC_TIMEOUT + Duration::from_secs(1),
            "timeout do cliente excedeu DEFAULT_CLIENT_IPC_TIMEOUT: {elapsed:?}"
        );
        let _ = idle_stop_tx.send(true);
        let _ = idle_task.await;

        // 3. Cliente: listener Unix mock respondendo payload > MAX_EVIDENTIAL_IPC_LINE_BYTES sem '\n'
        //    deve falhar determinísticamente por limite excedido sem esperar timeout.
        let oversized_socket_path = tmp.path().join("oversized-mock.sock");
        let oversized_listener = tokio::net::UnixListener::bind(&oversized_socket_path).unwrap();
        let (oversized_stop_tx, mut oversized_stop_rx) = watch::channel(false);
        let oversized_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = oversized_listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf).await;
                let payload_chunk = vec![b'B'; 16 * 1024];
                let mut written = 0usize;
                while written < MAX_EVIDENTIAL_IPC_LINE_BYTES + 64 * 1024 {
                    if stream.write_all(&payload_chunk).await.is_err() {
                        break;
                    }
                    written += payload_chunk.len();
                }
                let _ = oversized_stop_rx.changed().await;
            }
        });

        let oversized_client =
            EvidentialDaemonClient::new(&oversized_socket_path, &daemon_pk_hex).unwrap();
        let oversized_res = tokio::time::timeout(
            Duration::from_secs(2),
            oversized_client.send_command(&EvidentialIpcCommand::Status),
        )
        .await
        .expect("cliente deve rejeitar resposta oversized rapidamente sem esperar timeout");
        let oversized_err = oversized_res.expect_err("resposta oversized deve falhar fechado");
        let oversized_err_msg = oversized_err.to_string().to_lowercase();
        assert!(
            oversized_err_msg.contains("limite") || oversized_err_msg.contains("max"),
            "erro de resposta oversized deve indicar limite excedido: {oversized_err}"
        );
        let _ = oversized_stop_tx.send(true);
        let _ = oversized_task.await;
    }
}
