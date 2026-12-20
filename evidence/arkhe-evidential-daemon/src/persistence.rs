//! Interface assíncrona do actor dedicado de persistência evidencial (âncora + SQLite WAL).
//!
//! Separa completamente o plano de atendimento IPC no runtime Tokio das operações bloqueantes
//! de persistência (`file.sync_all`, `sync_parent_dir` e `SQLite BEGIN IMMEDIATE` com
//! `PRAGMA synchronous = FULL`), utilizando fila limitada (`tokio::sync::mpsc::channel`) com
//! resposta via `tokio::sync::oneshot` e política fail-closed de sobrecarga.

use crate::anchor::verify_anchor_proof;
use crate::protocol::{
    AnchorCommitment, AnchorProof, DaemonReceiptSigner, EvidenceAnchor, EvidentialError,
    EvidentialReceipt, WalEntry,
};
use crate::wal::SqliteWalConnection;
use arkhe_core::evidence::EvidenceEnvelope;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

/// Capacidade padrão da fila limitada do actor dedicado de persistência.
pub const DEFAULT_PERSISTENCE_QUEUE_CAPACITY: usize = 64;

/// Política fail-closed aplicada quando a fila limitada do actor de persistência atinge o limite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceOverloadPolicy {
    /// Rejeita imediatamente (`try_send`) sem bloquear worker threads do Tokio e sem buffer ilimitado.
    FailClosedRejectImmediate,
}

/// Requisição atômica enviada ao actor de persistência para ancorar, assinar e gravar no WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorAndAppendRequest {
    pub commitment: AnchorCommitment,
    pub envelope: EvidenceEnvelope,
}

/// Resultado confirmado pelo actor após ancoragem verificada, assinatura `ML-DSA-65` e commit no WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorAndAppendOutcome {
    pub anchor_proof: AnchorProof,
    pub receipt: EvidentialReceipt,
}

/// Erro tipado por estágio da operação `anchor_and_append`, preservando mapeamento exato de códigos IPC.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PersistenceStageError {
    #[error("fila de persistência evidencial saturada (fail-closed, capacidade {capacity})")]
    Overloaded { capacity: usize },
    #[error("{0}")]
    AnchorFailed(EvidentialError),
    #[error("{0}")]
    SigningFailed(EvidentialError),
    #[error("{0}")]
    WalPersistFailed(EvidentialError),
    #[error("actor de persistência evidencial indisponível (fail-closed): {0}")]
    Unavailable(String),
}

impl From<PersistenceStageError> for EvidentialError {
    fn from(err: PersistenceStageError) -> Self {
        match err {
            PersistenceStageError::Overloaded { capacity } => {
                EvidentialError::PersistenceOverloaded { capacity }
            }
            PersistenceStageError::AnchorFailed(e)
            | PersistenceStageError::SigningFailed(e)
            | PersistenceStageError::WalPersistFailed(e) => e,
            PersistenceStageError::Unavailable(msg) => EvidentialError::PersistenceUnavailable(msg),
        }
    }
}

/// Comando enfileirado na fila limitada do actor dedicado de persistência.
#[derive(Debug)]
pub enum PersistenceCommand {
    AnchorAndAppend {
        request: Box<AnchorAndAppendRequest>,
        reply: oneshot::Sender<Result<AnchorAndAppendOutcome, PersistenceStageError>>,
    },
    ProbeStorageHealth {
        reply: oneshot::Sender<Result<(), EvidentialError>>,
    },
}

/// Handle assíncrono não bloqueante para o actor dedicado de persistência (âncora + SQLite WAL).
///
/// Toda submissão usa `try_send` na fila limitada `tokio::sync::mpsc::channel` com política
/// fail-closed (`PersistenceOverloadPolicy::FailClosedRejectImmediate`) e aguarda conclusão
/// por meio de um canal `tokio::sync::oneshot`.
#[derive(Clone, Debug)]
pub struct AsyncPersistenceHandle {
    tx: mpsc::Sender<PersistenceCommand>,
    queue_capacity: usize,
    overload_policy: PersistenceOverloadPolicy,
    entry_count: Arc<AtomicU64>,
    full_scan_count: Arc<AtomicU64>,
}

impl AsyncPersistenceHandle {
    /// Inicia o actor dedicado de persistência em uma thread SO própria (`std::thread::spawn`)
    /// com a capacidade padrão de fila limitada (`DEFAULT_PERSISTENCE_QUEUE_CAPACITY`).
    pub async fn spawn(
        wal_path: &Path,
        anchor: Arc<dyn EvidenceAnchor>,
        signer: Arc<dyn DaemonReceiptSigner>,
        pinned_anchor_pk_hex: String,
    ) -> Result<(Self, Vec<WalEntry>), EvidentialError> {
        Self::spawn_with_capacity(
            wal_path,
            anchor,
            signer,
            pinned_anchor_pk_hex,
            DEFAULT_PERSISTENCE_QUEUE_CAPACITY,
        )
        .await
    }

    /// Inicia o actor dedicado de persistência em uma thread SO própria (`std::thread::spawn`)
    /// com capacidade explícita de fila limitada e política fail-closed de sobrecarga.
    ///
    /// A thread dedicada detém a posse exclusiva da conexão SQLite (`SqliteWalConnection`) e
    /// executa abertura/replay do WAL, reconciliação da âncora, `anchor_commitment`, verificação
    /// de prova, assinatura `ML-DSA-65` e `wal.append_atomic` fora das worker threads Tokio.
    pub async fn spawn_with_capacity(
        wal_path: &Path,
        anchor: Arc<dyn EvidenceAnchor>,
        signer: Arc<dyn DaemonReceiptSigner>,
        pinned_anchor_pk_hex: String,
        queue_capacity: usize,
    ) -> Result<(Self, Vec<WalEntry>), EvidentialError> {
        if queue_capacity == 0 {
            return Err(EvidentialError::Wal(
                "capacidade da fila de persistência deve ser maior que zero (fail-closed)".into(),
            ));
        }

        let entry_count = Arc::new(AtomicU64::new(0));
        let full_scan_count = Arc::new(AtomicU64::new(0));
        let (tx, mut rx) = mpsc::channel::<PersistenceCommand>(queue_capacity);
        let (init_tx, init_rx) = oneshot::channel::<Result<Vec<WalEntry>, EvidentialError>>();

        let actor_wal_path = wal_path.to_path_buf();
        let actor_entry_count = Arc::clone(&entry_count);
        let actor_full_scan_count = Arc::clone(&full_scan_count);
        let normalized_anchor_pk = pinned_anchor_pk_hex.trim().to_ascii_lowercase();

        std::thread::Builder::new()
            .name("arkhe-evidential-persistence".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let msg = format!(
                            "falha ao inicializar runtime isolado do actor de persistência: {err}"
                        );
                        let _ = init_tx.send(Err(EvidentialError::PersistenceUnavailable(msg)));
                        return;
                    }
                };

                rt.block_on(async move {
                    let (mut wal, entries) = match SqliteWalConnection::open_and_load(
                        &actor_wal_path,
                        actor_entry_count,
                        actor_full_scan_count,
                    ) {
                        Ok(loaded) => loaded,
                        Err(err) => {
                            let _ = init_tx.send(Err(err));
                            return;
                        }
                    };

                    let wal_tip = match wal.wal_tip() {
                        Ok(tip) => tip,
                        Err(err) => {
                            let _ = init_tx.send(Err(err));
                            return;
                        }
                    };
                    if let Err(err) = anchor.reconcile_with_wal_tip(&wal_tip).await {
                        let _ = init_tx.send(Err(err));
                        return;
                    }

                    if init_tx.send(Ok(entries)).is_err() {
                        return;
                    }

                    while let Some(cmd) = rx.recv().await {
                        match cmd {
                            PersistenceCommand::AnchorAndAppend { request, reply } => {
                                let outcome = execute_anchor_and_append(
                                    &mut wal,
                                    anchor.as_ref(),
                                    signer.as_ref(),
                                    &normalized_anchor_pk,
                                    *request,
                                )
                                .await;
                                let _ = reply.send(outcome);
                            }
                            PersistenceCommand::ProbeStorageHealth { reply } => {
                                let outcome = match wal.probe_health() {
                                    Ok(tip) => anchor.probe_health(&tip).await,
                                    Err(err) => Err(err),
                                };
                                let _ = reply.send(outcome);
                            }
                        }
                    }
                });
            })
            .map_err(|e| {
                EvidentialError::PersistenceUnavailable(format!(
                    "falha ao iniciar thread dedicada de persistência: {e}"
                ))
            })?;

        let entries = init_rx.await.map_err(|_| {
            EvidentialError::PersistenceUnavailable(
                "actor de persistência encerrou antes de concluir a inicialização".into(),
            )
        })??;

        let handle = Self::from_channel(
            tx,
            queue_capacity,
            PersistenceOverloadPolicy::FailClosedRejectImmediate,
            entry_count,
            full_scan_count,
        )?;
        Ok((handle, entries))
    }

    /// Constrói um `AsyncPersistenceHandle` a partir de um canal limitado já conectado ao actor.
    pub fn from_channel(
        tx: mpsc::Sender<PersistenceCommand>,
        queue_capacity: usize,
        overload_policy: PersistenceOverloadPolicy,
        entry_count: Arc<AtomicU64>,
        full_scan_count: Arc<AtomicU64>,
    ) -> Result<Self, EvidentialError> {
        if queue_capacity == 0 {
            return Err(EvidentialError::Wal(
                "capacidade da fila de persistência deve ser maior que zero (fail-closed)".into(),
            ));
        }
        Ok(Self {
            tx,
            queue_capacity,
            overload_policy,
            entry_count,
            full_scan_count,
        })
    }

    /// Capacidade máxima configurada para a fila limitada do actor.
    pub fn queue_capacity(&self) -> usize {
        self.queue_capacity
    }

    /// Política fail-closed de sobrecarga aplicada quando a fila atinge `queue_capacity()`.
    pub fn overload_policy(&self) -> PersistenceOverloadPolicy {
        self.overload_policy
    }

    /// Quantidade atual de entradas comprometidas no WAL em leitura atômica O(1).
    pub fn wal_len(&self) -> u64 {
        self.entry_count.load(Ordering::Acquire)
    }

    /// Quantidade de varreduras completas do WAL executadas desde a abertura do actor.
    pub fn wal_full_scan_count(&self) -> u64 {
        self.full_scan_count.load(Ordering::Acquire)
    }

    /// Enfileira de forma não bloqueante a operação atômica de ancoragem + assinatura + commit no WAL.
    ///
    /// Quando a fila limitada atinge `queue_capacity()`, falha fechado imediatamente com
    /// `PersistenceStageError::Overloaded { capacity }` sem bloquear o worker Tokio.
    pub async fn anchor_and_append(
        &self,
        request: AnchorAndAppendRequest,
    ) -> Result<AnchorAndAppendOutcome, PersistenceStageError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = PersistenceCommand::AnchorAndAppend {
            request: Box::new(request),
            reply: reply_tx,
        };

        match self.overload_policy {
            PersistenceOverloadPolicy::FailClosedRejectImmediate => {
                self.tx.try_send(cmd).map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => PersistenceStageError::Overloaded {
                        capacity: self.queue_capacity,
                    },
                    mpsc::error::TrySendError::Closed(_) => PersistenceStageError::Unavailable(
                        "canal de comandos do actor de persistência encerrado".into(),
                    ),
                })?;
            }
        }

        reply_rx.await.map_err(|_| {
            PersistenceStageError::Unavailable(
                "actor de persistência encerrou antes de responder via oneshot".into(),
            )
        })?
    }

    /// Executa sonda de saúde não bloqueante no actor dedicado para verificar a acessibilidade
    /// do SQLite WAL e o estado do ledger de ancoragem.
    pub async fn probe_storage_health(&self) -> Result<(), EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(PersistenceCommand::ProbeStorageHealth { reply: reply_tx })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: self.queue_capacity,
                },
                mpsc::error::TrySendError::Closed(_) => EvidentialError::PersistenceUnavailable(
                    "canal de comandos do actor de persistência encerrado".into(),
                ),
            })?;
        reply_rx.await.map_err(|_| {
            EvidentialError::PersistenceUnavailable(
                "actor de persistência encerrou antes de responder sonda de saúde".into(),
            )
        })?
    }
}

async fn execute_anchor_and_append(
    wal: &mut SqliteWalConnection,
    anchor: &dyn EvidenceAnchor,
    signer: &dyn DaemonReceiptSigner,
    pinned_anchor_pk_hex: &str,
    request: AnchorAndAppendRequest,
) -> Result<AnchorAndAppendOutcome, PersistenceStageError> {
    let AnchorAndAppendRequest {
        commitment,
        envelope,
    } = request;

    // 1. Âncora ANTES do WAL: qualquer falha ou prova forjável aborta sem tocar no SQLite WAL.
    let anchor_proof = anchor
        .anchor_commitment(&commitment)
        .await
        .map_err(PersistenceStageError::AnchorFailed)?;
    verify_anchor_proof(&commitment, &anchor_proof, pinned_anchor_pk_hex)
        .map_err(PersistenceStageError::AnchorFailed)?;

    // 2. Assina o recibo evidencial com a chave ML-DSA-65 fixada do daemon.
    let receipt = signer
        .sign_receipt(
            &envelope.record_hash.to_hex(),
            &commitment.prospective_mmr_root.to_hex(),
            commitment.prospective_leaf_count,
            commitment.wal_sequence,
            &anchor_proof.anchor_id,
            &anchor_proof.proof_digest_hex,
        )
        .map_err(PersistenceStageError::SigningFailed)?;

    // 3. Persiste atomicamente no SQLite WAL em transação BEGIN IMMEDIATE com synchronous = FULL.
    let wal_entry = WalEntry {
        wal_sequence: commitment.wal_sequence,
        envelope,
        anchor_proof: anchor_proof.clone(),
        receipt: receipt.clone(),
    };
    wal.append_atomic(&wal_entry)
        .map_err(PersistenceStageError::WalPersistFailed)?;

    Ok(AnchorAndAppendOutcome {
        anchor_proof,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::Digest32;
    use arkhe_wormgraph::WormGraph;

    fn sample_request(seq: u64) -> AnchorAndAppendRequest {
        let envelope = WormGraph::build_canonical_envelope(
            "arkhe-evidential-daemon:unit",
            Digest32::blake3(b"arkhe:unit:subject\0", &seq.to_le_bytes()),
            Digest32::blake3(b"arkhe:unit:payload\0", &seq.to_le_bytes()),
            None,
            vec![],
        );
        AnchorAndAppendRequest {
            commitment: AnchorCommitment {
                record_hash: envelope.record_hash,
                prospective_mmr_root: envelope.record_hash,
                prospective_leaf_count: seq,
                wal_sequence: seq,
            },
            envelope,
        }
    }

    #[tokio::test]
    async fn bounded_queue_fails_closed_when_full() {
        let (tx, _rx) = mpsc::channel(1);
        let handle = AsyncPersistenceHandle::from_channel(
            tx,
            1,
            PersistenceOverloadPolicy::FailClosedRejectImmediate,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(1)),
        )
        .expect("construir handle com fila de capacidade 1");

        // Preenche o único slot da fila com uma requisição pendente (o receptor não drena).
        let h1 = handle.clone();
        let first = tokio::spawn(async move { h1.anchor_and_append(sample_request(1)).await });
        tokio::task::yield_now().await;

        // Segunda requisição deve falhar fechado imediatamente sem bloquear.
        let second_err = handle
            .anchor_and_append(sample_request(2))
            .await
            .expect_err("fila cheia deve rejeitar em modo fail-closed");
        assert_eq!(
            second_err,
            PersistenceStageError::Overloaded { capacity: 1 }
        );
        assert_eq!(
            EvidentialError::from(second_err),
            EvidentialError::PersistenceOverloaded { capacity: 1 }
        );

        first.abort();
    }

    #[tokio::test]
    async fn closed_actor_channel_fails_closed() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let handle = AsyncPersistenceHandle::from_channel(
            tx,
            1,
            PersistenceOverloadPolicy::FailClosedRejectImmediate,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        )
        .expect("construir handle");

        let err = handle
            .anchor_and_append(sample_request(1))
            .await
            .expect_err("canal fechado deve retornar indisponível");
        assert!(matches!(err, PersistenceStageError::Unavailable(_)));
    }
}
