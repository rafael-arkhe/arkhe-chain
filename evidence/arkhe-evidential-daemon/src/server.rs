//! Motor do `arkhe-evidential-daemon`, servidor Unix `0o600` com `SO_PEERCRED` e cliente com chave fixada.

use crate::anchor::verify_anchor_proof;
use crate::crypto::{parse_ml_dsa_65_public_key_hex, PinnedMlDsa65Verifier};
use crate::protocol::{
    AnchorCommitment, DaemonReceiptSigner, EvidenceAnchor, EvidentialError, EvidentialIpcCommand,
    EvidentialIpcResponse, EvidentialPeerCredentials, EvidentialPeerPolicy, EvidentialReceipt,
    EvidentialWalStore, WalEntry, CODE_ANCHOR_FAILED_WAL_ROLLED_BACK, CODE_ENVELOPE_REJECTED,
    CODE_INVALID_REQUEST, CODE_OK, CODE_PEER_CRED_UNAVAILABLE, CODE_SIGNING_FAILED,
    CODE_UNAUTHORIZED_PEER_PID, CODE_UNAUTHORIZED_PEER_UID, CODE_WAL_PERSIST_FAILED,
    CODE_WRITE_BACKPRESSURE,
};
use crate::wal::SqliteEvidentialWal;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_safety_transport::{bind_restricted_unix_listener, read_peer_credentials};
use arkhe_wormgraph::WormGraph;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{watch, Mutex, Semaphore};

/// Limite padrão de escritas concorrentes pendentes antes de rejeitar em modo fail-closed.
pub const DEFAULT_MAX_PENDING_WRITES: usize = 16;

/// Motor evidencial isolado envolvendo `arkhe_wormgraph::WormGraph` com WAL durável,
/// assinatura `ML-DSA-65` fixada e ordenação estrita âncora-antes-do-WAL.
pub struct EvidentialDaemonEngine {
    graph: WormGraph,
    wal: Arc<SqliteEvidentialWal>,
    peer_policy: EvidentialPeerPolicy,
    signer: Arc<dyn DaemonReceiptSigner>,
    anchor: Arc<dyn EvidenceAnchor>,
    pinned_anchor_pk_hex: String,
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
        Self::open_with_max_pending_writes(
            wal_path,
            peer_policy,
            signer,
            anchor,
            pinned_anchor_pk_hex,
            DEFAULT_MAX_PENDING_WRITES,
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
        if max_pending_writes == 0 {
            return Err(EvidentialError::Protocol(
                "max_pending_writes deve ser >= 1 (fail-closed)".into(),
            ));
        }
        let _ = parse_ml_dsa_65_public_key_hex(&pinned_anchor_pk_hex)?;
        let (wal, entries) = SqliteEvidentialWal::open_and_load(wal_path)?;
        let wal = Arc::new(wal);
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

        let wal_tip = wal.wal_tip()?;
        let _reconciliation = anchor.reconcile_with_wal_tip(&wal_tip).await?;

        Ok(Self {
            graph,
            wal,
            peer_policy,
            signer,
            anchor,
            pinned_anchor_pk_hex: pinned_anchor_pk_hex.trim().to_ascii_lowercase(),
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
        self.wal.full_scan_count()
    }

    async fn snapshot_meta(&self) -> (String, usize, u64) {
        let root = self.graph.mmr_root().await.to_hex();
        let mmr_len = self.graph.mmr_len().await;
        let wal_len = self.wal.len().unwrap_or(mmr_len as u64);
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
                let wal_sequence = match self.wal.len() {
                    Ok(len) => len.saturating_add(1),
                    Err(err) => {
                        let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                        return Self::error_response(
                            CODE_WAL_PERSIST_FAILED,
                            Some(creds),
                            root,
                            mmr_len,
                            wal_len,
                            err.to_string(),
                        );
                    }
                };
                let commitment = AnchorCommitment {
                    record_hash: envelope.record_hash,
                    prospective_mmr_root,
                    prospective_leaf_count,
                    wal_sequence,
                };

                // 2. Âncora ANTES do WAL: qualquer falha ou prova forjável aborta sem tocar no WAL/WormGraph.
                let anchor_proof = match self.anchor.anchor_commitment(&commitment).await {
                    Ok(proof) => proof,
                    Err(err) => {
                        let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                        return Self::error_response(
                            CODE_ANCHOR_FAILED_WAL_ROLLED_BACK,
                            Some(creds),
                            root,
                            mmr_len,
                            wal_len,
                            err.to_string(),
                        );
                    }
                };

                if let Err(err) =
                    verify_anchor_proof(&commitment, &anchor_proof, &self.pinned_anchor_pk_hex)
                {
                    let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                    return Self::error_response(
                        CODE_ANCHOR_FAILED_WAL_ROLLED_BACK,
                        Some(creds),
                        root,
                        mmr_len,
                        wal_len,
                        err.to_string(),
                    );
                }

                // 3. Assina o recibo evidencial com a chave ML-DSA-65 fixada do daemon.
                let receipt = match self.signer.sign_receipt(
                    &envelope.record_hash.to_hex(),
                    &prospective_mmr_root.to_hex(),
                    prospective_leaf_count,
                    wal_sequence,
                    &anchor_proof.anchor_id,
                    &anchor_proof.proof_digest_hex,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                        return Self::error_response(
                            CODE_SIGNING_FAILED,
                            Some(creds),
                            root,
                            mmr_len,
                            wal_len,
                            err.to_string(),
                        );
                    }
                };

                // 4. Persiste atomicamente no SQLite WAL em transação durável.
                let wal_entry = WalEntry {
                    wal_sequence,
                    envelope: envelope.clone(),
                    anchor_proof,
                    receipt: receipt.clone(),
                };
                if let Err(err) = self.wal.append_atomic_async(wal_entry).await {
                    let (root, mmr_len, wal_len) = self.snapshot_meta().await;
                    return Self::error_response(
                        CODE_WAL_PERSIST_FAILED,
                        Some(creds),
                        root,
                        mmr_len,
                        wal_len,
                        err.to_string(),
                    );
                }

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
pub const DEFAULT_IPC_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Alias compatível para timeout padrão de leitura por peer.
pub const DEFAULT_PEER_READ_TIMEOUT: std::time::Duration = DEFAULT_IPC_READ_TIMEOUT;

/// Timeout padrão de drenagem de conexões em andamento no encerramento gracioso.
pub const DEFAULT_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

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
    let mut lines = BufReader::new(reader).lines();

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
            res = tokio::time::timeout(read_timeout, lines.next_line()) => res,
        };
        let line = match next_line {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) | Ok(Err(_)) => break,
            Err(_) => {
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
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| EvidentialError::Io(format!("falha ao conectar ao socket: {e}")))?;
        let mut encoded = serde_json::to_vec(cmd)
            .map_err(|e| EvidentialError::Protocol(format!("falha ao serializar comando: {e}")))?;
        encoded.push(b'\n');
        stream
            .write_all(&encoded)
            .await
            .map_err(|e| EvidentialError::Io(format!("falha ao enviar comando: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| EvidentialError::Io(format!("falha ao dar flush no comando: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| EvidentialError::Io(format!("falha ao ler resposta IPC: {e}")))?;
        if n == 0 {
            return Err(EvidentialError::Protocol(
                "daemon fechou a conexão sem resposta".into(),
            ));
        }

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
}
