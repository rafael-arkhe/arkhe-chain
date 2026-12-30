//! Multi-rail custody bundle types and pure offline verification.
//!
//! Zero raw queries, answers, or document chunks appear in any custody record or external rail.
//! Only cryptographic digests, opaque evidence identifiers, signed checkpoints, RFC 3161 tokens
//! with embedded CRL collateral, Rekor inclusion witnesses, and Bitcoin SPV proofs are stored.

use crate::revocation::RevocationCollateral;
use crate::CustodyError;
use arkhe_chain::{
    verify_recorded_witness, verify_recorded_witness_with_root, AnchorProof, RekorInclusionWitness,
};
use arkhe_verify_core::rfc3161::{
    verify_cms_ocsp_responses_offline, verify_rfc3161_cms_token_with_crls, VerifiedRfc3161Token,
};
use arkhe_verify_core::snapshot_checkpoint::{SignedSnapshotCheckpoint, SnapshotCheckpointTrust};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};

const CUSTODY_COMMIT_DOMAIN: &[u8] = b"ARKHE:CUSTODY:COMMIT:v1\0";
const CUSTODY_COMPENSATE_DOMAIN: &[u8] = b"ARKHE:CUSTODY:COMPENSATE:v1\0";

/// Estado explícito da máquina de estados Saga/ancoragem de um recibo de custódia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustodySagaStatus {
    #[default]
    CustodyCommitted,
    Anchored,
    PartiallyAnchored,
    CompensationRequired,
    Compensated,
}

impl CustodySagaStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CustodyCommitted => "custody_committed",
            Self::Anchored => "anchored",
            Self::PartiallyAnchored => "partially_anchored",
            Self::CompensationRequired => "compensation_required",
            Self::Compensated => "compensated",
        }
    }
}

/// Tombstone assinado e imutável de compensação semântica para âncoras públicas append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompensationTombstone {
    /// Chave de idempotência ponta a ponta (`commitment_digest_hex`).
    pub saga_id: String,
    pub receipt_id: String,
    pub stage: String,
    pub reason: String,
    pub recorded_at_unix: i64,
    pub tombstone_digest_hex: String,
    pub kms_signature_b64: String,
    pub kms_key_id: String,
}

/// Requisição idempotente para `POST /v1/custody/proofs/{receipt_id}/compensate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyCompensateRequest {
    /// Chave de idempotência ponta a ponta (`commitment_digest_hex`).
    pub saga_id: String,
    /// Estágio de baixa cardinalidade onde ocorreu a divergência (ex.: `ask_outbox_reconcile`).
    pub stage: String,
    /// Motivo estruturado da compensação semântica.
    pub reason: String,
}

/// Resposta idempotente de `POST /v1/custody/proofs/{receipt_id}/compensate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyCompensateResponse {
    pub receipt_id: String,
    pub saga_id: String,
    pub saga_status: CustodySagaStatus,
    pub already_compensated: bool,
    pub tombstone: CompensationTombstone,
}

/// Calcula o resumo criptográfico determinístico (BLAKE3, 32 bytes) de um tombstone de compensação.
pub fn canonical_tombstone_digest(
    saga_id: &str,
    receipt_id: &str,
    stage: &str,
    reason: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CUSTODY_COMPENSATE_DOMAIN);
    hasher.update(&(saga_id.len() as u32).to_be_bytes());
    hasher.update(saga_id.as_bytes());
    hasher.update(&(receipt_id.len() as u32).to_be_bytes());
    hasher.update(receipt_id.as_bytes());
    hasher.update(&(stage.len() as u32).to_be_bytes());
    hasher.update(stage.as_bytes());
    hasher.update(&(reason.len() as u32).to_be_bytes());
    hasher.update(reason.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Digest-only custody commit request sent by `arkhe-ask` to `arkhe-custody`.
/// Never carries raw query text, raw answer text, or raw document chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyCommitRequest {
    /// 64-char hex digest (SHA-256 or BLAKE3) of the user query.
    pub query_digest_hex: String,
    /// 64-char hex digest (SHA-256 or BLAKE3) of the generated answer.
    pub answer_digest_hex: String,
    /// Opaque identifiers of grounded evidence chunks (never raw chunk text).
    pub evidence_ids: Vec<String>,
    /// 64-char hex MMR root that must match `snapshot_checkpoint.mmr_root_hex`.
    pub mmr_root_hex: String,
    /// Signed corpus snapshot checkpoint binding the MMR root to a trusted authority.
    pub snapshot_checkpoint: SignedSnapshotCheckpoint,
    /// Optional opaque tenant identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

impl CustodyCommitRequest {
    /// Validates structural invariants (64-hex digests, matching MMR root) and computes
    /// the deterministic 32-byte commitment digest anchored across all external rails.
    pub fn canonical_commitment_digest(&self) -> Result<[u8; 32], CustodyError> {
        let query_digest = decode_hex32(&self.query_digest_hex, "query_digest_hex")?;
        let answer_digest = decode_hex32(&self.answer_digest_hex, "answer_digest_hex")?;
        let mmr_root = decode_hex32(&self.mmr_root_hex, "mmr_root_hex")?;
        if mmr_root != self.snapshot_checkpoint.mmr_root {
            return Err(CustodyError::InvalidRequest(
                "mmr_root_hex does not match snapshot_checkpoint.mmr_root".into(),
            ));
        }

        let mut sorted_ids = self.evidence_ids.clone();
        sorted_ids.sort();

        let mut hasher = blake3::Hasher::new();
        hasher.update(CUSTODY_COMMIT_DOMAIN);
        hasher.update(&query_digest);
        hasher.update(&answer_digest);
        hasher.update(&mmr_root);
        hasher.update(&(self.snapshot_checkpoint.tenant_id.len() as u32).to_be_bytes());
        hasher.update(self.snapshot_checkpoint.tenant_id.as_bytes());
        hasher.update(&(self.snapshot_checkpoint.snapshot_id.len() as u32).to_be_bytes());
        hasher.update(self.snapshot_checkpoint.snapshot_id.as_bytes());
        hasher.update(&(self.snapshot_checkpoint.leaf_count as u64).to_be_bytes());
        hasher.update(&self.snapshot_checkpoint.issued_at.to_be_bytes());
        hasher.update(&(sorted_ids.len() as u32).to_be_bytes());
        for id in &sorted_ids {
            hasher.update(&(id.len() as u32).to_be_bytes());
            hasher.update(id.as_bytes());
        }
        Ok(*hasher.finalize().as_bytes())
    }
}

/// Verified Bitcoin L1 `OP_RETURN` anchor receipt with SPV proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinAnchorReceipt {
    /// Big-endian display transaction ID (64 hex chars).
    pub txid: String,
    /// 37-byte `ARKHE` + 32-byte commitment payload in hex (74 hex chars).
    pub op_return_hex: String,
    /// Must be `true`; unbroadcasted stubs are rejected by offline verifiers.
    pub broadcast: bool,
    /// Offline-verifiable Bitcoin SPV inclusion + PoW header chain proof.
    pub proof: AnchorProof,
}

/// Complete, self-contained multi-rail custody bundle verifiable completely offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiRailCustodyBundle {
    pub version: u32,
    pub receipt_id: String,
    pub created_at_unix: i64,
    pub commitment_digest_hex: String,
    pub query_digest_hex: String,
    pub answer_digest_hex: String,
    pub evidence_ids: Vec<String>,
    pub snapshot_checkpoint: SignedSnapshotCheckpoint,
    /// Base64 Ed25519 signature from the isolated KMS/HSM over `commitment_digest`.
    pub kms_signature_b64: String,
    pub kms_key_id: String,
    /// Base64 DER RFC 3161 CMS TimeStampToken with CRLs embedded in `SignedData.crls`.
    pub rfc3161_token_der_b64: String,
    /// Fresh CRL/OCSP revocation collateral captured at seal time.
    pub revocation_collateral: RevocationCollateral,
    /// Live Sigstore Rekor `hashedrekord` inclusion witness (when anchored to Rekor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_witness: Option<RekorInclusionWitness>,
    /// Live Bitcoin `OP_RETURN` broadcast + SPV proof (when anchored to Bitcoin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_anchor: Option<BitcoinAnchorReceipt>,
    /// Estado explícito da máquina de estados Saga/ancoragem do recibo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saga_status: Option<CustodySagaStatus>,
    /// Tombstone assinado de compensação semântica/quarentena quando aplicável.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensation_tombstone: Option<CompensationTombstone>,
}

/// Compact receipt returned synchronously to `arkhe-ask` on `POST /v1/custody/commit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyCommitResponse {
    pub receipt_id: String,
    pub commitment_digest_hex: String,
    pub created_at_unix: i64,
    pub tsa_sealed: bool,
    pub rekor_log_index: Option<u64>,
    pub bitcoin_txid: Option<String>,
    pub bitcoin_confirmations: Option<u32>,
}

impl From<&MultiRailCustodyBundle> for CustodyCommitResponse {
    fn from(b: &MultiRailCustodyBundle) -> Self {
        Self {
            receipt_id: b.receipt_id.clone(),
            commitment_digest_hex: b.commitment_digest_hex.clone(),
            created_at_unix: b.created_at_unix,
            tsa_sealed: !b.rfc3161_token_der_b64.is_empty(),
            rekor_log_index: b.rekor_witness.as_ref().map(|w| w.log_index),
            bitcoin_txid: b.bitcoin_anchor.as_ref().map(|a| a.txid.clone()),
            bitcoin_confirmations: b.bitcoin_anchor.as_ref().map(|a| a.proof.confirmations),
        }
    }
}

/// Offline trust anchors used to verify a [`MultiRailCustodyBundle`] with zero network access.
#[derive(Debug, Clone)]
pub struct OfflineCustodyTrust {
    pub snapshot_trust: SnapshotCheckpointTrust,
    pub kms_verifying_key: [u8; 32],
    pub tsa_trust_anchors_der: Vec<Vec<u8>>,
    /// Optional custom Sigstore `trusted_root.json` (defaults to pinned public Rekor root when `None`).
    pub rekor_trusted_root_json: Option<String>,
    pub require_rekor: bool,
    pub require_bitcoin: bool,
    pub min_bitcoin_confirmations: u32,
    /// Política SPV Bitcoin com checkpoint fixado para verificação offline fail-closed.
    pub bitcoin_chain_policy: Option<arkhe_chain::BitcoinChainPolicy>,
}

/// Result summary of a successful offline multi-rail custody verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineVerificationReport {
    pub commitment_digest: [u8; 32],
    pub rfc3161: VerifiedRfc3161Token,
    pub rekor_verified: bool,
    pub bitcoin_verified: bool,
    pub bitcoin_confirmations: Option<u32>,
}

/// Verifies every rail in a [`MultiRailCustodyBundle`] completely offline with zero network access:
/// 1. Canonical commitment digest recomputation.
/// 2. Signed corpus snapshot checkpoint signature verification.
/// 3. KMS/HSM Ed25519 checkpoint signature verification.
/// 4. RFC 3161 CMS token verification (RSA/P-256/P-384, `SignerInfo.sid`, `id-kp-timeStamping` EKU,
///    and CRL revocation evaluation at `TSTInfo.genTime` using embedded + collateral CRLs).
/// 5. Sigstore Rekor `hashedrekord` inclusion + checkpoint + SET signature verification.
/// 6. Bitcoin `OP_RETURN` `broadcast == true` + SPV Merkle inclusion + PoW header chain verification.
pub fn verify_custody_bundle_offline(
    bundle: &MultiRailCustodyBundle,
    trust: &OfflineCustodyTrust,
) -> Result<OfflineVerificationReport, CustodyError> {
    if bundle.version != 1 {
        return Err(CustodyError::Verification(format!(
            "unsupported custody bundle version: {}",
            bundle.version
        )));
    }

    // 1. Recompute canonical commitment digest from digest-only fields.
    let req_view = CustodyCommitRequest {
        query_digest_hex: bundle.query_digest_hex.clone(),
        answer_digest_hex: bundle.answer_digest_hex.clone(),
        evidence_ids: bundle.evidence_ids.clone(),
        mmr_root_hex: hex::encode(bundle.snapshot_checkpoint.mmr_root),
        snapshot_checkpoint: bundle.snapshot_checkpoint.clone(),
        tenant_id: Some(bundle.snapshot_checkpoint.tenant_id.clone()),
    };
    let expected_digest = req_view.canonical_commitment_digest()?;
    let claimed_digest = decode_hex32(&bundle.commitment_digest_hex, "commitment_digest_hex")?;
    if expected_digest != claimed_digest {
        return Err(CustodyError::Verification(
            "commitment_digest_hex does not match recomputed canonical digest".into(),
        ));
    }

    // 2. Verify signed corpus snapshot checkpoint.
    bundle
        .snapshot_checkpoint
        .verify(
            &bundle.snapshot_checkpoint.tenant_id,
            &bundle.snapshot_checkpoint.mmr_root,
            None,
            &trust.snapshot_trust,
        )
        .map_err(|e| CustodyError::SnapshotCheckpoint(e.to_string()))?;

    // 3. Verify KMS Ed25519 signature over commitment_digest.
    let vk = VerifyingKey::from_bytes(&trust.kms_verifying_key)
        .map_err(|e| CustodyError::Verification(format!("invalid KMS verifying key: {e}")))?;
    let sig_bytes = STANDARD
        .decode(&bundle.kms_signature_b64)
        .map_err(|e| CustodyError::Verification(format!("invalid KMS signature base64: {e}")))?;
    let sig = Ed25519Signature::from_slice(&sig_bytes)
        .map_err(|e| CustodyError::Verification(format!("invalid KMS Ed25519 signature: {e}")))?;
    vk.verify(&expected_digest, &sig)
        .map_err(|_| CustodyError::Verification("KMS signature verification failed".into()))?;

    // 4. Verify RFC 3161 CMS TimeStampToken + embedded & collateral CRL/OCSP revocation offline.
    let token_der = STANDARD
        .decode(&bundle.rfc3161_token_der_b64)
        .map_err(|e| CustodyError::Verification(format!("invalid RFC 3161 base64: {e}")))?;
    let extra_crls = bundle.revocation_collateral.decode_crls()?;
    let rfc3161 = verify_rfc3161_cms_token_with_crls(
        &token_der,
        &expected_digest,
        &trust.tsa_trust_anchors_der,
        &extra_crls,
    )
    .map_err(|e| CustodyError::Verification(format!("RFC 3161 verification failed: {e}")))?;

    let ocsp_responses = bundle.revocation_collateral.decode_ocsp_responses()?;
    if !ocsp_responses.is_empty() {
        verify_cms_ocsp_responses_offline(
            &token_der,
            &trust.tsa_trust_anchors_der,
            &ocsp_responses,
            rfc3161.gen_time,
        )
        .map_err(|e| {
            CustodyError::Verification(format!("RFC 6960 OCSP verification failed: {e}"))
        })?;
    }

    // 5. Verify Sigstore Rekor inclusion witness (if present or required).
    let rekor_verified = match (&bundle.rekor_witness, trust.require_rekor) {
        (Some(witness), _) => {
            if let Some(custom_root) = trust.rekor_trusted_root_json.as_deref() {
                verify_recorded_witness_with_root(&expected_digest, witness, custom_root).map_err(
                    |e| CustodyError::Rekor(format!("offline Rekor verify failed: {e}")),
                )?;
            } else {
                verify_recorded_witness(&expected_digest, witness).map_err(|e| {
                    CustodyError::Rekor(format!("offline Rekor verify failed: {e}"))
                })?;
            }
            true
        }
        (None, true) => {
            return Err(CustodyError::Rekor(
                "missing required Rekor inclusion witness".into(),
            ));
        }
        (None, false) => false,
    };

    // 6. Verify Bitcoin OP_RETURN SPV proof (if present or required).
    let (bitcoin_verified, bitcoin_confirmations) =
        match (&bundle.bitcoin_anchor, trust.require_bitcoin) {
            (Some(anchor), _) => {
                if !anchor.broadcast {
                    return Err(CustodyError::Bitcoin(
                        "bitcoin_anchor.broadcast is false (unbroadcasted stub rejected)".into(),
                    ));
                }
                let chain_policy = trust.bitcoin_chain_policy.as_ref().ok_or_else(|| {
                    CustodyError::Bitcoin(
                        "missing pinned BitcoinChainPolicy for offline SPV verification".into(),
                    )
                })?;
                if chain_policy.min_confirmations < trust.min_bitcoin_confirmations {
                    return Err(CustodyError::Bitcoin(
                        "BitcoinChainPolicy.min_confirmations below trust.min_bitcoin_confirmations"
                            .into(),
                    ));
                }
                anchor
                    .proof
                    .verify(&expected_digest, chain_policy)
                    .map_err(|e| {
                        CustodyError::Bitcoin(format!("offline Bitcoin SPV failed: {e}"))
                    })?;
                if !anchor
                    .txid
                    .eq_ignore_ascii_case(&anchor.proof.txid_display_hex())
                {
                    return Err(CustodyError::Bitcoin(
                        "bitcoin_anchor.txid does not match SPV proof txid".into(),
                    ));
                }
                (true, Some(anchor.proof.confirmations))
            }
            (None, true) => {
                return Err(CustodyError::Bitcoin(
                    "missing required Bitcoin OP_RETURN anchor proof".into(),
                ));
            }
            (None, false) => (false, None),
        };

    Ok(OfflineVerificationReport {
        commitment_digest: expected_digest,
        rfc3161,
        rekor_verified,
        bitcoin_verified,
        bitcoin_confirmations,
    })
}

pub fn decode_hex32(value: &str, field: &str) -> Result<[u8; 32], CustodyError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CustodyError::InvalidRequest(format!(
            "{field} must be a 64-character hex digest"
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|e| CustodyError::InvalidRequest(format!("invalid hex in {field}: {e}")))?;
    Ok(out)
}
