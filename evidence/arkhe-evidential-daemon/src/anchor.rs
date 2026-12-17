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
use std::fs::OpenOptions;
use std::io::Write;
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
        wal_tip: Option<&WalTip>,
    ) -> Result<AnchorReconciliationReport, EvidentialError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| EvidentialError::AnchorFailed("lock da âncora envenenado".into()))?;

        if !self.ledger_path.exists() {
            return Ok(AnchorReconciliationReport::default());
        }
        if self.ledger_path.is_dir() {
            if wal_tip.is_none() {
                return Ok(AnchorReconciliationReport::default());
            }
            return Err(EvidentialError::AnchorFailed(format!(
                "caminho do ledger de ancoragem é um diretório com WAL não vazio: {}",
                self.ledger_path.display()
            )));
        }

        let bytes = std::fs::read(&self.ledger_path).map_err(|e| {
            EvidentialError::AnchorFailed(format!(
                "falha ao ler ledger de ancoragem {}: {e}",
                self.ledger_path.display()
            ))
        })?;

        let mut parsed_proofs: Vec<(AnchorProof, usize)> = Vec::new();
        let mut offset = 0usize;
        let mut last_valid_end = 0usize;
        let mut line_num = 0usize;
        let mut truncated_tail_bytes = 0u64;

        while offset < bytes.len() {
            if let Some(rel_nl) = bytes[offset..].iter().position(|&b| b == b'\n') {
                line_num += 1;
                let line_slice = &bytes[offset..offset + rel_nl];
                let line_end = offset + rel_nl + 1;
                if line_slice.iter().all(|b| b.is_ascii_whitespace()) {
                    offset = line_end;
                    last_valid_end = line_end;
                    continue;
                }
                let proof: AnchorProof = serde_json::from_slice(line_slice).map_err(|e| {
                    EvidentialError::AnchorFailed(format!(
                        "prova de ancoragem corrompida na linha {line_num} em {} (fail-closed): {e}",
                        self.ledger_path.display()
                    ))
                })?;
                parsed_proofs.push((proof, line_end));
                offset = line_end;
                last_valid_end = line_end;
            } else {
                truncated_tail_bytes = (bytes.len() - last_valid_end) as u64;
                break;
            }
        }

        let committed_leaf_count = wal_tip.map(|tip| tip.leaf_count).unwrap_or(0);
        let committed_record_hash =
            wal_tip.map(|tip| tip.record_hash_hex.trim().to_ascii_lowercase());
        let mut reconciled_orphaned_proofs = 0u64;

        while let Some((last_proof, _)) = parsed_proofs.last() {
            let exceeds_leaf_count = last_proof.leaf_count > committed_leaf_count;
            let mismatched_tip_hash = match &committed_record_hash {
                Some(tip_hash) if last_proof.leaf_count == committed_leaf_count => {
                    last_proof.record_hash_hex.trim().to_ascii_lowercase() != *tip_hash
                }
                _ => false,
            };
            if exceeds_leaf_count || mismatched_tip_hash {
                parsed_proofs.pop();
                reconciled_orphaned_proofs = reconciled_orphaned_proofs.saturating_add(1);
            } else {
                break;
            }
        }

        let target_len = parsed_proofs
            .last()
            .map(|(_, end_offset)| *end_offset)
            .unwrap_or(0);
        let committed_proofs = parsed_proofs.len() as u64;

        if target_len < bytes.len() {
            let file = OpenOptions::new()
                .write(true)
                .open(&self.ledger_path)
                .map_err(|e| {
                    EvidentialError::AnchorFailed(format!(
                        "falha ao abrir ledger de ancoragem {} para reconciliação: {e}",
                        self.ledger_path.display()
                    ))
                })?;
            file.set_len(target_len as u64).map_err(|e| {
                EvidentialError::AnchorFailed(format!(
                    "falha ao truncar ledger de ancoragem {} durante reconciliação: {e}",
                    self.ledger_path.display()
                ))
            })?;
            file.sync_all().map_err(|e| {
                EvidentialError::AnchorFailed(format!(
                    "falha no sync após reconciliação do ledger de ancoragem {}: {e}",
                    self.ledger_path.display()
                ))
            })?;
            tracing::warn!(
                ledger_path = %self.ledger_path.display(),
                committed_proofs,
                reconciled_orphaned_proofs,
                truncated_tail_bytes,
                recovered_size_bytes = target_len as u64,
                "ledger de ancoragem reconciliado na inicialização contra o topo comprometido do WAL"
            );
        }

        Ok(AnchorReconciliationReport {
            committed_proofs,
            reconciled_orphaned_proofs,
            truncated_tail_bytes,
        })
    }
}
