//! Âncora externa com assinatura `ML-DSA-65` e verificação fail-closed antes do commit no WAL.

use crate::crypto::{
    parse_ml_dsa_65_public_key_hex, verify_ml_dsa_65_with_pinned_key, MlDsa65DaemonSigner,
};
use crate::protocol::{
    AnchorCommitment, AnchorProof, AnchorReconciliationReport, DaemonReceiptSigner, EvidenceAnchor,
    EvidentialError, WalTip, FIPS204_ANCHOR_CONTEXT,
};
use crate::wal::sync_parent_dir;
use async_trait::async_trait;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use tokio::sync::{mpsc, oneshot};

/// Limite padrão de escritas bloqueantes pendentes no ledger de ancoragem.
pub const DEFAULT_MAX_PENDING_ANCHOR_WRITES: usize = 16;
const DEFAULT_ANCHOR_QUEUE_CAPACITY: usize = 64;

/// Limite máximo de bytes por linha JSON (NDJSON) no ledger de ancoragem em arquivo.
pub const MAX_ANCHOR_LEDGER_LINE_BYTES: usize = 64 * 1024;

/// Limite máximo de bytes totais lidos do ledger de ancoragem em arquivo (fail-closed).
pub const MAX_ANCHOR_LEDGER_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Lê uma única linha delimitada por `\n` do ledger de ancoragem respeitando
/// `MAX_ANCHOR_LEDGER_LINE_BYTES` por linha e `MAX_ANCHOR_LEDGER_TOTAL_BYTES` acumulados.
/// Retorna `Ok(None)` em EOF limpo e falha fechado (`Err`) ao exceder qualquer teto.
fn read_bounded_ledger_line<R: BufRead>(
    reader: &mut R,
    total_bytes: &mut usize,
    ledger_path: &Path,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let line_limit = (MAX_ANCHOR_LEDGER_LINE_BYTES as u64).saturating_add(1);
    let bytes_read = reader
        .by_ref()
        .take(line_limit)
        .read_until(b'\n', &mut buf)
        .map_err(|e| {
            format!(
                "falha ao ler ledger de ancoragem {}: {e}",
                ledger_path.display()
            )
        })?;

    if bytes_read == 0 {
        return Ok(None);
    }

    *total_bytes = total_bytes.saturating_add(bytes_read);
    if *total_bytes > MAX_ANCHOR_LEDGER_TOTAL_BYTES {
        return Err(format!(
            "ledger de ancoragem {} excedeu o limite máximo total de {MAX_ANCHOR_LEDGER_TOTAL_BYTES} bytes (fail-closed)",
            ledger_path.display()
        ));
    }

    let ended_with_newline = buf.last() == Some(&b'\n');
    if buf.len() > MAX_ANCHOR_LEDGER_LINE_BYTES
        && !(buf.len() == MAX_ANCHOR_LEDGER_LINE_BYTES.saturating_add(1) && ended_with_newline)
    {
        return Err(format!(
            "linha do ledger de ancoragem {} excedeu o limite máximo de {MAX_ANCHOR_LEDGER_LINE_BYTES} bytes (fail-closed)",
            ledger_path.display()
        ));
    }

    if ended_with_newline {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }

    String::from_utf8(buf).map(Some).map_err(|e| {
        format!(
            "linha UTF-8 inválida no ledger de ancoragem {} (fail-closed): {e}",
            ledger_path.display()
        )
    })
}

/// Verifica fail-closed uma `AnchorProof` contra `AnchorCommitment` e a chave pública `ML-DSA-65`
/// fixada da autoridade de ancoragem.
///
/// Rejeita qualquer prova zerada, vazia, divergente ou não assinada quando `dev-insecure-anchors`
/// está desabilitada (padrão de produção).
pub fn verify_anchor_proof(
    commitment: &AnchorCommitment,
    proof: &AnchorProof,
    pinned_anchor_pk_hex: &str,
) -> Result<(), EvidentialError> {
    if proof.anchor_id.trim().is_empty() {
        return Err(EvidentialError::InvalidAnchorProof(
            "anchor_id vazio".into(),
        ));
    }
    if proof.record_hash_hex.trim().to_ascii_lowercase() != commitment.record_hash.to_hex() {
        return Err(EvidentialError::InvalidAnchorProof(
            "record_hash da prova diverge do compromisso".into(),
        ));
    }
    if proof.mmr_root_hex.trim().to_ascii_lowercase() != commitment.prospective_mmr_root.to_hex() {
        return Err(EvidentialError::InvalidAnchorProof(
            "mmr_root da prova diverge da raiz MMR prospectiva".into(),
        ));
    }
    if proof.leaf_count != commitment.prospective_leaf_count {
        return Err(EvidentialError::InvalidAnchorProof(
            "leaf_count da prova diverge do compromisso".into(),
        ));
    }

    let expected_digest = AnchorProof::expected_proof_digest(commitment, &proof.anchor_id);
    if expected_digest.0 == [0u8; 32]
        || proof.proof_digest_hex.trim().to_ascii_lowercase() != expected_digest.to_hex()
    {
        return Err(EvidentialError::InvalidAnchorProof(
            "proof_digest_hex zerado ou divergente do digest canônico".into(),
        ));
    }

    #[cfg(not(feature = "dev-insecure-anchors"))]
    {
        let pinned_pk = parse_ml_dsa_65_public_key_hex(pinned_anchor_pk_hex)?;
        let payload = proof.signing_payload();
        verify_ml_dsa_65_with_pinned_key(
            &pinned_pk,
            pinned_anchor_pk_hex,
            &proof.authority_public_key_hex,
            &payload,
            FIPS204_ANCHOR_CONTEXT,
            &proof.fips204_context_hex,
            &proof.authority_signature_hex,
        )
        .map_err(|e| EvidentialError::InvalidAnchorProof(e.to_string()))?;
    }

    #[cfg(feature = "dev-insecure-anchors")]
    {
        let _ = pinned_anchor_pk_hex;
    }

    Ok(())
}

/// Núcleo síncrono da âncora em arquivo, de posse exclusiva da thread dedicada do actor (sem `Mutex`).
struct FileLedgerAnchorCore {
    anchor_id: String,
    ledger_path: PathBuf,
    authority_signer: MlDsa65DaemonSigner,
    file: Option<File>,
}

impl FileLedgerAnchorCore {
    fn anchor_commitment_blocking(
        &mut self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        let proof_digest = AnchorProof::expected_proof_digest(commitment, &self.anchor_id);
        let mut proof = AnchorProof {
            anchor_id: self.anchor_id.clone(),
            record_hash_hex: commitment.record_hash.to_hex(),
            mmr_root_hex: commitment.prospective_mmr_root.to_hex(),
            leaf_count: commitment.prospective_leaf_count,
            proof_digest_hex: proof_digest.to_hex(),
            authority_public_key_hex: self.authority_signer.public_key_hex(),
            fips204_context_hex: hex::encode(FIPS204_ANCHOR_CONTEXT),
            authority_signature_hex: String::new(),
        };
        let payload = proof.signing_payload();
        proof.authority_signature_hex = self
            .authority_signer
            .sign_raw_with_context(&payload, FIPS204_ANCHOR_CONTEXT)?;

        let mut encoded = serde_json::to_vec(&proof).map_err(|e| {
            EvidentialError::AnchorFailed(format!("falha ao serializar prova de ancoragem: {e}"))
        })?;
        encoded.push(b'\n');

        let mut created_now = false;
        if self.file.is_none() {
            if let Some(parent) = self.ledger_path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        EvidentialError::AnchorFailed(format!(
                            "falha ao criar diretório do ledger de ancoragem {}: {e}",
                            parent.display()
                        ))
                    })?;
                }
            }

            let existed = self.ledger_path.exists();
            let opened = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.ledger_path)
                .map_err(|e| {
                    EvidentialError::AnchorFailed(format!(
                        "falha ao abrir ledger de ancoragem {}: {e}",
                        self.ledger_path.display()
                    ))
                })?;
            self.file = Some(opened);
            created_now = !existed;
        }

        let write_res = {
            let file = self
                .file
                .as_mut()
                .expect("arquivo de âncora inicializado acima");
            file.write_all(&encoded).and_then(|_| file.sync_all())
        };
        if let Err(e) = write_res {
            self.file = None;
            return Err(EvidentialError::AnchorFailed(format!(
                "falha ao persistir âncora em {}: {e}",
                self.ledger_path.display()
            )));
        }

        if created_now {
            sync_parent_dir(&self.ledger_path).map_err(|e| {
                EvidentialError::AnchorFailed(format!(
                    "falha ao sincronizar diretório pai do ledger de ancoragem {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
        }

        Ok(proof)
    }

    fn reconcile_with_wal_tip_blocking(
        &mut self,
        tip: &WalTip,
    ) -> Result<AnchorReconciliationReport, EvidentialError> {
        // Fecha qualquer descritor aberto antes de ler/substituir atomicamente o arquivo de âncora.
        self.file = None;

        if !self.ledger_path.exists() || self.ledger_path.is_dir() {
            return Ok(AnchorReconciliationReport::default());
        }

        let file = File::open(&self.ledger_path).map_err(|e| {
            EvidentialError::AnchorReconciliationFailed(format!(
                "falha ao abrir ledger de ancoragem {} para reconciliação: {e}",
                self.ledger_path.display()
            ))
        })?;
        let mut reader = BufReader::new(file);
        let mut raw_lines = Vec::new();
        let mut total_bytes = 0usize;
        while let Some(line) =
            read_bounded_ledger_line(&mut reader, &mut total_bytes, &self.ledger_path)
                .map_err(EvidentialError::AnchorReconciliationFailed)?
        {
            raw_lines.push(line);
        }

        let non_empty: Vec<&str> = raw_lines
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect();
        let total = non_empty.len();

        let mut retained: Vec<&str> = Vec::with_capacity(total);
        let mut reconciled_orphans: u64 = 0;

        let tip_record_hash_hex = tip.record_hash.map(|h| h.to_hex());

        for (idx, line) in non_empty.iter().enumerate() {
            match serde_json::from_str::<AnchorProof>(line) {
                Ok(proof) => {
                    let mismatched_tip_hash = match &tip_record_hash_hex {
                        Some(tip_hash) if proof.leaf_count == tip.wal_sequence => {
                            proof.record_hash_hex.trim().to_ascii_lowercase() != *tip_hash
                        }
                        _ => false,
                    };
                    if proof.leaf_count <= tip.wal_sequence && !mismatched_tip_hash {
                        retained.push(line);
                    } else {
                        reconciled_orphans = reconciled_orphans.saturating_add(1);
                    }
                }
                Err(err) => {
                    if idx + 1 == total {
                        // Linha final truncada por queda durante escrita da âncora antes do commit no WAL.
                        reconciled_orphans = reconciled_orphans.saturating_add(1);
                    } else {
                        return Err(EvidentialError::AnchorReconciliationFailed(format!(
                            "registro de âncora corrompido na linha {} de {} (fail-closed): {err}",
                            idx + 1,
                            self.ledger_path.display()
                        )));
                    }
                }
            }
        }

        if reconciled_orphans > 0 {
            let tmp_name = format!(
                "{}.reconcile.{}.tmp",
                self.ledger_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("anchor"),
                std::process::id()
            );
            let tmp_path = self.ledger_path.with_file_name(tmp_name);
            {
                let mut tmp_file = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&tmp_path)
                    .map_err(|e| {
                        EvidentialError::AnchorReconciliationFailed(format!(
                            "falha ao criar arquivo temporário de reconciliação {}: {e}",
                            tmp_path.display()
                        ))
                    })?;
                for line in &retained {
                    tmp_file
                        .write_all(line.as_bytes())
                        .and_then(|_| tmp_file.write_all(b"\n"))
                        .map_err(|e| {
                            EvidentialError::AnchorReconciliationFailed(format!(
                                "falha ao gravar arquivo temporário de reconciliação {}: {e}",
                                tmp_path.display()
                            ))
                        })?;
                }
                tmp_file.sync_all().map_err(|e| {
                    EvidentialError::AnchorReconciliationFailed(format!(
                        "falha ao sincronizar arquivo temporário de reconciliação {}: {e}",
                        tmp_path.display()
                    ))
                })?;
            }
            std::fs::rename(&tmp_path, &self.ledger_path).map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                EvidentialError::AnchorReconciliationFailed(format!(
                    "falha ao substituir atomicamente ledger de ancoragem {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
            sync_parent_dir(&self.ledger_path).map_err(|e| {
                EvidentialError::AnchorReconciliationFailed(format!(
                    "falha ao sincronizar diretório pai após reconciliação de {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
            tracing::warn!(
                ledger = %self.ledger_path.display(),
                retained_anchors = retained.len(),
                reconciled_orphans,
                wal_sequence = tip.wal_sequence,
                "âncoras órfãs reconciliadas na inicialização contra o topo do WAL"
            );
        }

        Ok(AnchorReconciliationReport {
            retained_anchors: retained.len() as u64,
            reconciled_orphans,
        })
    }

    fn probe_health_blocking(&self, tip: &WalTip) -> Result<(), EvidentialError> {
        if tip.wal_sequence == 0 {
            if self.ledger_path.exists() {
                let meta = std::fs::metadata(&self.ledger_path).map_err(|e| {
                    EvidentialError::AnchorFailed(format!(
                        "falha ao inspecionar ledger de ancoragem {}: {e}",
                        self.ledger_path.display()
                    ))
                })?;
                if !meta.is_file() {
                    return Err(EvidentialError::AnchorFailed(format!(
                        "caminho do ledger de ancoragem {} não é arquivo regular",
                        self.ledger_path.display()
                    )));
                }
            } else if let Some(parent) = self.ledger_path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    return Err(EvidentialError::AnchorFailed(format!(
                        "diretório pai do ledger de ancoragem inacessível: {}",
                        parent.display()
                    )));
                }
            }
            return Ok(());
        }

        let file = File::open(&self.ledger_path).map_err(|e| {
            EvidentialError::AnchorFailed(format!(
                "ledger de ancoragem inacessível em {}: {e}",
                self.ledger_path.display()
            ))
        })?;
        let mut reader = BufReader::new(file);
        let mut total_bytes = 0usize;
        let mut last_proof: Option<AnchorProof> = None;
        while let Some(line) =
            read_bounded_ledger_line(&mut reader, &mut total_bytes, &self.ledger_path)
                .map_err(EvidentialError::AnchorFailed)?
        {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let proof: AnchorProof = serde_json::from_str(trimmed).map_err(|e| {
                EvidentialError::AnchorFailed(format!(
                    "registro corrompido no ledger de ancoragem {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
            last_proof = Some(proof);
        }

        let Some(last) = last_proof else {
            return Err(EvidentialError::AnchorFailed(format!(
                "ledger de ancoragem vazio com WAL na sequência {}",
                tip.wal_sequence
            )));
        };
        if last.leaf_count < tip.wal_sequence {
            return Err(EvidentialError::AnchorFailed(format!(
                "ledger de ancoragem atrasado (leaf_count={}, wal_sequence={})",
                last.leaf_count, tip.wal_sequence
            )));
        }
        Ok(())
    }
}

enum AnchorActorCommand {
    Anchor {
        commitment: AnchorCommitment,
        reply: oneshot::Sender<Result<AnchorProof, EvidentialError>>,
    },
    Reconcile {
        tip: WalTip,
        reply: oneshot::Sender<Result<AnchorReconciliationReport, EvidentialError>>,
    },
    ProbeHealth {
        tip: WalTip,
        reply: oneshot::Sender<Result<(), EvidentialError>>,
    },
}

/// Âncora local durável separada do WAL, assinando cada compromisso com chave `ML-DSA-65`
/// da autoridade de ancoragem e persistindo com `fsync` em thread dedicada (sem `std::sync::Mutex`)
/// antes de liberar o commit no WAL.
pub struct FileLedgerEvidenceAnchor {
    authority_public_key_hex: String,
    tx: mpsc::Sender<AnchorActorCommand>,
    queue_capacity: usize,
}

impl FileLedgerEvidenceAnchor {
    pub fn new(
        anchor_id: impl Into<String>,
        ledger_path: impl AsRef<Path>,
        authority_signer: MlDsa65DaemonSigner,
    ) -> Self {
        let authority_public_key_hex = authority_signer.public_key_hex();
        let queue_capacity = DEFAULT_ANCHOR_QUEUE_CAPACITY;
        let (tx, mut rx) = mpsc::channel::<AnchorActorCommand>(queue_capacity);
        let mut core = FileLedgerAnchorCore {
            anchor_id: anchor_id.into(),
            ledger_path: ledger_path.as_ref().to_path_buf(),
            authority_signer,
            file: None,
        };

        let spawn_res = std::thread::Builder::new()
            .name("arkhe-evidential-anchor".into())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        AnchorActorCommand::Anchor { commitment, reply } => {
                            let _ = reply.send(core.anchor_commitment_blocking(&commitment));
                        }
                        AnchorActorCommand::Reconcile { tip, reply } => {
                            let _ = reply.send(core.reconcile_with_wal_tip_blocking(&tip));
                        }
                        AnchorActorCommand::ProbeHealth { tip, reply } => {
                            let _ = reply.send(core.probe_health_blocking(&tip));
                        }
                    }
                }
            });
        if let Err(err) = spawn_res {
            tracing::error!(
                error = %err,
                "falha ao iniciar thread dedicada da âncora; requisições falharão fechado"
            );
        }

        Self {
            authority_public_key_hex,
            tx,
            queue_capacity,
        }
    }

    pub fn authority_public_key_hex(&self) -> String {
        self.authority_public_key_hex.clone()
    }
}

#[async_trait]
impl EvidenceAnchor for FileLedgerEvidenceAnchor {
    async fn anchor_commitment(
        &self,
        commitment: &AnchorCommitment,
    ) -> Result<AnchorProof, EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(AnchorActorCommand::Anchor {
                commitment: commitment.clone(),
                reply: reply_tx,
            })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: self.queue_capacity,
                },
                mpsc::error::TrySendError::Closed(_) => EvidentialError::AnchorFailed(
                    "actor dedicado de ancoragem indisponível (fail-closed)".into(),
                ),
            })?;
        reply_rx.await.map_err(|_| {
            EvidentialError::AnchorFailed(
                "actor dedicado de ancoragem encerrou antes de responder".into(),
            )
        })?
    }

    async fn reconcile_with_wal_tip(
        &self,
        tip: &WalTip,
    ) -> Result<AnchorReconciliationReport, EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(AnchorActorCommand::Reconcile {
                tip: tip.clone(),
                reply: reply_tx,
            })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: self.queue_capacity,
                },
                mpsc::error::TrySendError::Closed(_) => {
                    EvidentialError::AnchorReconciliationFailed(
                        "actor dedicado de ancoragem indisponível (fail-closed)".into(),
                    )
                }
            })?;
        reply_rx.await.map_err(|_| {
            EvidentialError::AnchorReconciliationFailed(
                "actor dedicado de ancoragem encerrou antes de reconciliar".into(),
            )
        })?
    }

    async fn probe_health(&self, tip: &WalTip) -> Result<(), EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(AnchorActorCommand::ProbeHealth {
                tip: tip.clone(),
                reply: reply_tx,
            })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: self.queue_capacity,
                },
                mpsc::error::TrySendError::Closed(_) => EvidentialError::AnchorFailed(
                    "actor dedicado de ancoragem indisponível (fail-closed)".into(),
                ),
            })?;
        reply_rx.await.map_err(|_| {
            EvidentialError::AnchorFailed(
                "actor dedicado de ancoragem encerrou antes de responder sonda de saúde".into(),
            )
        })?
    }
}
