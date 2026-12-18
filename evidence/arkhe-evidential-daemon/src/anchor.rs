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
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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

/// Âncora local durável separada do WAL, assinando cada compromisso com chave `ML-DSA-65`
/// da autoridade de ancoragem e persistindo com `fsync` antes de liberar o commit no WAL.
pub struct FileLedgerEvidenceAnchor {
    anchor_id: String,
    ledger_path: PathBuf,
    authority_signer: MlDsa65DaemonSigner,
    write_lock: Mutex<()>,
}

impl FileLedgerEvidenceAnchor {
    pub fn new(
        anchor_id: impl Into<String>,
        ledger_path: impl AsRef<Path>,
        authority_signer: MlDsa65DaemonSigner,
    ) -> Self {
        Self {
            anchor_id: anchor_id.into(),
            ledger_path: ledger_path.as_ref().to_path_buf(),
            authority_signer,
            write_lock: Mutex::new(()),
        }
    }

    pub fn authority_public_key_hex(&self) -> String {
        self.authority_signer.public_key_hex()
    }
}

#[async_trait]
impl EvidenceAnchor for FileLedgerEvidenceAnchor {
    async fn anchor_commitment(
        &self,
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

        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| EvidentialError::AnchorFailed("lock da âncora envenenado".into()))?;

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
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.ledger_path)
            .map_err(|e| {
                EvidentialError::AnchorFailed(format!(
                    "falha ao abrir ledger de ancoragem {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
        file.write_all(&encoded)
            .and_then(|_| file.sync_all())
            .map_err(|e| {
                EvidentialError::AnchorFailed(format!(
                    "falha ao persistir âncora em {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
        if !existed {
            sync_parent_dir(&self.ledger_path).map_err(|e| {
                EvidentialError::AnchorFailed(format!(
                    "falha ao sincronizar diretório pai do ledger de ancoragem {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
        }

        Ok(proof)
    }

    async fn reconcile_with_wal_tip(
        &self,
        tip: &WalTip,
    ) -> Result<AnchorReconciliationReport, EvidentialError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            EvidentialError::AnchorReconciliationFailed("lock da âncora envenenado".into())
        })?;

        if !self.ledger_path.exists() || self.ledger_path.is_dir() {
            return Ok(AnchorReconciliationReport::default());
        }

        let file = File::open(&self.ledger_path).map_err(|e| {
            EvidentialError::AnchorReconciliationFailed(format!(
                "falha ao abrir ledger de ancoragem {} para reconciliação: {e}",
                self.ledger_path.display()
            ))
        })?;
        let raw_lines: Vec<String> = BufReader::new(file)
            .lines()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                EvidentialError::AnchorReconciliationFailed(format!(
                    "falha ao ler ledger de ancoragem {}: {e}",
                    self.ledger_path.display()
                ))
            })?;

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

    async fn probe_health(&self, tip: &WalTip) -> Result<(), EvidentialError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| EvidentialError::AnchorFailed("lock da âncora envenenado".into()))?;

        if self.ledger_path.is_dir() {
            return Err(EvidentialError::AnchorFailed(
                "caminho do ledger de ancoragem aponta para um diretório".into(),
            ));
        }

        if !self.ledger_path.exists() {
            if tip.wal_sequence > 0 {
                return Err(EvidentialError::AnchorFailed(
                    "ledger de ancoragem ausente para WAL não vazio".into(),
                ));
            }
            if let Some(parent) = self.ledger_path.parent() {
                if !parent.as_os_str().is_empty() && !parent.is_dir() {
                    return Err(EvidentialError::AnchorFailed(
                        "diretório pai do ledger de ancoragem inacessível".into(),
                    ));
                }
            }
            return Ok(());
        }

        let file = File::open(&self.ledger_path).map_err(|e| {
            EvidentialError::AnchorFailed(format!("falha ao abrir ledger de ancoragem: {e}"))
        })?;
        let mut max_leaf_count = 0u64;
        for line_res in BufReader::new(file).lines() {
            let line = line_res.map_err(|e| {
                EvidentialError::AnchorFailed(format!("falha ao ler ledger de ancoragem: {e}"))
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let proof: AnchorProof = serde_json::from_str(trimmed).map_err(|e| {
                EvidentialError::AnchorFailed(format!("registro de âncora corrompido: {e}"))
            })?;
            max_leaf_count = max_leaf_count.max(proof.leaf_count);
        }

        if tip.wal_sequence > 0 && max_leaf_count < tip.wal_sequence {
            return Err(EvidentialError::AnchorFailed(
                "ledger de ancoragem atrasado em relação ao topo do WAL".into(),
            ));
        }

        Ok(())
    }
}
