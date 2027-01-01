use arkhe_core::Digest32;
pub use arkhe_mmr::PROFILE_DIGEST_HEX;
use arkhe_mmr::{InclusionProof, Mmr};
use async_trait::async_trait;
use std::collections::HashSet;

pub const DEFAULT_STREAM_ID: &str = "wormgraph";

/// Código normativo de falha fechada para divergência de recuperação PITR (`DB-T24` / `DB-ASI-I13`).
pub const ERR_DB_ASI_RECOVERY_DIVERGENCE: &str = "ERR_DB_ASI_RECOVERY_DIVERGENCE";

/// Erro determinístico fail-closed da restauração Point-in-Time Recovery (PITR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitrError {
    pub code: &'static str,
    pub status: RegenerationStatus,
    pub detail: String,
}

impl std::fmt::Display for PitrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FAIL_CLOSED: {}: {} ({:?})",
            self.code, self.detail, self.status
        )
    }
}

impl std::error::Error for PitrError {}

fn akg_mmr_size(leaf_count: u64) -> u64 {
    leaf_count
        .saturating_mul(2)
        .saturating_sub(leaf_count.count_ones() as u64)
}

/// Advance persisted MMR peaks by a single newly appended leaf in `O(log N)` time.
///
/// Matches `rebuild(&[prev_leaves..., new_leaf])` bit-for-bit without reading
/// historical leaves.
pub fn advance_peaks(
    prev_leaf_count: u64,
    prev_peaks: &[Digest32],
    new_leaf: Digest32,
) -> Result<MmrSnapshot, RegenerationStatus> {
    if prev_leaf_count >= u64::MAX / 2 {
        return Err(RegenerationStatus::Refused(RefusalReason::LimitExceeded));
    }
    if prev_peaks.len() != prev_leaf_count.count_ones() as usize {
        return Err(RegenerationStatus::Refused(
            RefusalReason::PeakCountMismatch,
        ));
    }

    let mut raw_peaks: Vec<[u8; 32]> = Vec::with_capacity(prev_peaks.len() + 1);
    raw_peaks.extend(prev_peaks.iter().map(|p| p.0));

    let mut cur = arkhe_mmr::leaf_hash(&new_leaf.0);
    let merges = prev_leaf_count.trailing_ones() as usize;
    for _ in 0..merges {
        let left = raw_peaks.pop().ok_or(RegenerationStatus::Refused(
            RefusalReason::PeakCountMismatch,
        ))?;
        cur = arkhe_mmr::node_hash(&left, &cur);
    }
    raw_peaks.push(cur);

    let leaf_count = prev_leaf_count + 1;
    let mmr_size = akg_mmr_size(leaf_count);
    let root = arkhe_mmr::bag_peaks(leaf_count, &raw_peaks);
    let peaks = raw_peaks.into_iter().map(Digest32).collect();

    Ok(MmrSnapshot {
        leaf_count,
        mmr_size,
        root: Digest32(root),
        peaks,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointBinding {
    pub tenant_id: String,
    pub stream_id: String,
    pub leaf_count: u64,
    pub mmr_size: u64,
    pub root: Digest32,
    pub peaks: Vec<Digest32>,
    pub profile_digest: Digest32,
    pub covered_up_to: Digest32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencedRecord {
    pub append_sequence: u64,
    pub record_hash: Digest32,
}

#[async_trait]
pub trait OrderedRecordSource {
    async fn prefix(
        &self,
        tenant_id: &str,
        stream_id: &str,
        limit: u64,
    ) -> Result<Vec<SequencedRecord>, SourceError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceError(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegenerationLimits {
    pub max_leaf_count: u64,
}

impl Default for RegenerationLimits {
    fn default() -> Self {
        Self {
            max_leaf_count: 1_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrSnapshot {
    pub leaf_count: u64,
    pub mmr_size: u64,
    pub root: Digest32,
    pub peaks: Vec<Digest32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Divergence {
    LeafCount {
        expected: u64,
        actual: u64,
    },
    MmrSize {
        expected: u64,
        actual: u64,
    },
    Root {
        expected: Digest32,
        actual: Digest32,
    },
    Peak {
        index: usize,
        expected: Digest32,
        actual: Digest32,
    },
    CoveredUpTo {
        expected: Digest32,
        actual: Digest32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncompleteReason {
    MissingLeaves { expected: u64, actual: u64 },
    SequenceNotIncreasing { index: usize },
    DuplicateRecordHash { index: usize },
    Source(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalReason {
    EmptyCheckpoint,
    ProfileMismatch,
    MmrSizeMismatch,
    PeakCountMismatch,
    LimitExceeded,
    LeafIndexOutOfBounds { index: usize, len: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegenerationStatus {
    Verified,
    Mismatch(Divergence),
    Incomplete(IncompleteReason),
    Refused(RefusalReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegenerationReport {
    pub status: RegenerationStatus,
    pub actual: Option<MmrSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorError(pub String);

#[async_trait]
pub trait CheckpointAnchor {
    async fn verify(&self, checkpoint: &CheckpointBinding) -> Result<(), AnchorError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredCheckpoint {
    checkpoint: CheckpointBinding,
}

impl AnchoredCheckpoint {
    pub fn binding(&self) -> &CheckpointBinding {
        &self.checkpoint
    }

    pub fn into_binding(self) -> CheckpointBinding {
        self.checkpoint
    }
}

pub async fn anchor_checkpoint<A: CheckpointAnchor + ?Sized>(
    checkpoint: CheckpointBinding,
    anchor: &A,
) -> Result<AnchoredCheckpoint, AnchorError> {
    anchor.verify(&checkpoint).await?;
    Ok(AnchoredCheckpoint { checkpoint })
}

impl CheckpointBinding {
    pub fn validate(&self) -> Result<(), RefusalReason> {
        if self.leaf_count == 0 {
            return Err(RefusalReason::EmptyCheckpoint);
        }
        if self.profile_digest.to_hex() != PROFILE_DIGEST_HEX {
            return Err(RefusalReason::ProfileMismatch);
        }
        if self.mmr_size != akg_mmr_size(self.leaf_count) {
            return Err(RefusalReason::MmrSizeMismatch);
        }
        if self.peaks.len() != self.leaf_count.count_ones() as usize {
            return Err(RefusalReason::PeakCountMismatch);
        }
        Ok(())
    }
}

pub fn rebuild(record_hashes: &[Digest32]) -> Result<MmrSnapshot, RegenerationStatus> {
    if record_hashes.is_empty() {
        return Err(RegenerationStatus::Refused(RefusalReason::EmptyCheckpoint));
    }

    let mut mmr = Mmr::new();
    for hash in record_hashes {
        mmr.append(hash.0);
    }

    let leaf_count = record_hashes.len() as u64;
    let mmr_size = mmr.node_count() as u64;
    let peaks = mmr.peaks().into_iter().map(Digest32).collect();
    let root = Digest32(mmr.root());

    Ok(MmrSnapshot {
        leaf_count,
        mmr_size,
        root,
        peaks,
    })
}

/// Reconstrói o snapshot `AKG-MMR-v2` e gera a prova de inclusão da folha `leaf_index`
/// em uma única passagem sobre `record_hashes`, sem alocar `Vec<u8>` por folha.
///
/// Produz `(MmrSnapshot, InclusionProof)` idênticos bit-a-bit à sequência
/// `rebuild(record_hashes)` + `Mmr::from_raw_leaves(&leaves).generate_proof(leaf_index)`.
pub fn rebuild_with_proof(
    record_hashes: &[Digest32],
    leaf_index: usize,
) -> Result<(MmrSnapshot, InclusionProof), RegenerationStatus> {
    if record_hashes.is_empty() {
        return Err(RegenerationStatus::Refused(RefusalReason::EmptyCheckpoint));
    }
    if leaf_index >= record_hashes.len() {
        return Err(RegenerationStatus::Refused(
            RefusalReason::LeafIndexOutOfBounds {
                index: leaf_index,
                len: record_hashes.len(),
            },
        ));
    }

    let mut mmr = Mmr::new();
    for hash in record_hashes {
        mmr.append_bytes(&hash.0);
    }

    let proof = mmr.generate_proof(leaf_index).map_err(|_| {
        RegenerationStatus::Refused(RefusalReason::LeafIndexOutOfBounds {
            index: leaf_index,
            len: record_hashes.len(),
        })
    })?;
    let snapshot = MmrSnapshot {
        leaf_count: record_hashes.len() as u64,
        mmr_size: mmr.node_count() as u64,
        root: Digest32(mmr.root()),
        peaks: mmr.peaks().into_iter().map(Digest32).collect(),
    };

    Ok((snapshot, proof))
}

/// Advances a validated `(prev_leaf_count, prev_peaks)` MMR state incrementally
/// over `new_leaves` in `O(delta + log N)` time using normative `AKG-MMR-v2`
/// (`arkhe_mmr`) leaf, node, and bagging rules.
///
/// Produces bit-for-bit identical `MmrSnapshot` outputs to [`rebuild`] over the
/// full concatenated leaf history.
pub fn advance_peaks_batch(
    prev_leaf_count: u64,
    prev_peaks: &[Digest32],
    new_leaves: &[Digest32],
) -> Result<MmrSnapshot, RegenerationStatus> {
    if prev_peaks.len() != prev_leaf_count.count_ones() as usize {
        return Err(RegenerationStatus::Refused(
            RefusalReason::PeakCountMismatch,
        ));
    }
    let final_leaf_count = prev_leaf_count
        .checked_add(new_leaves.len() as u64)
        .ok_or(RegenerationStatus::Refused(RefusalReason::LimitExceeded))?;
    if final_leaf_count == 0 {
        return Err(RegenerationStatus::Refused(RefusalReason::EmptyCheckpoint));
    }

    let mut peaks: Vec<[u8; 32]> = prev_peaks.iter().map(|p| p.0).collect();
    let mut leaf_count = prev_leaf_count;

    for hash in new_leaves {
        let mut cur = arkhe_mmr::leaf_hash(&hash.0);
        let merges = leaf_count.trailing_ones() as usize;
        for _ in 0..merges {
            let left = peaks.pop().expect("peak count matches leaf_count popcount");
            cur = arkhe_mmr::node_hash(&left, &cur);
        }
        peaks.push(cur);
        leaf_count += 1;
    }

    let mmr_size = akg_mmr_size(leaf_count);
    let root = Digest32(arkhe_mmr::bag_peaks(leaf_count, &peaks));
    let peaks = peaks.into_iter().map(Digest32).collect();

    Ok(MmrSnapshot {
        leaf_count,
        mmr_size,
        root,
        peaks,
    })
}

pub fn verify_checkpoint(
    checkpoint: &CheckpointBinding,
    records: &[SequencedRecord],
) -> RegenerationReport {
    if let Err(reason) = checkpoint.validate() {
        return RegenerationReport {
            status: RegenerationStatus::Refused(reason),
            actual: None,
        };
    }

    if (records.len() as u64) < checkpoint.leaf_count {
        return RegenerationReport {
            status: RegenerationStatus::Incomplete(IncompleteReason::MissingLeaves {
                expected: checkpoint.leaf_count,
                actual: records.len() as u64,
            }),
            actual: None,
        };
    }

    if (records.len() as u64) > checkpoint.leaf_count {
        return RegenerationReport {
            status: RegenerationStatus::Mismatch(Divergence::LeafCount {
                expected: checkpoint.leaf_count,
                actual: records.len() as u64,
            }),
            actual: None,
        };
    }

    let mut seen = HashSet::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        if index > 0 && record.append_sequence <= records[index - 1].append_sequence {
            return RegenerationReport {
                status: RegenerationStatus::Incomplete(IncompleteReason::SequenceNotIncreasing {
                    index,
                }),
                actual: None,
            };
        }
        if !seen.insert(record.record_hash) {
            return RegenerationReport {
                status: RegenerationStatus::Incomplete(IncompleteReason::DuplicateRecordHash {
                    index,
                }),
                actual: None,
            };
        }
    }

    let actual_covered = records
        .last()
        .expect("non-empty prefix after length check")
        .record_hash;
    if actual_covered != checkpoint.covered_up_to {
        return RegenerationReport {
            status: RegenerationStatus::Mismatch(Divergence::CoveredUpTo {
                expected: checkpoint.covered_up_to,
                actual: actual_covered,
            }),
            actual: None,
        };
    }

    let record_hashes: Vec<Digest32> = records.iter().map(|r| r.record_hash).collect();
    let actual = match rebuild(&record_hashes) {
        Ok(snapshot) => snapshot,
        Err(status) => {
            return RegenerationReport {
                status,
                actual: None,
            }
        }
    };

    if actual.mmr_size != checkpoint.mmr_size {
        return RegenerationReport {
            status: RegenerationStatus::Mismatch(Divergence::MmrSize {
                expected: checkpoint.mmr_size,
                actual: actual.mmr_size,
            }),
            actual: Some(actual),
        };
    }
    if actual.root != checkpoint.root {
        return RegenerationReport {
            status: RegenerationStatus::Mismatch(Divergence::Root {
                expected: checkpoint.root,
                actual: actual.root,
            }),
            actual: Some(actual),
        };
    }
    for (index, (expected, found)) in checkpoint.peaks.iter().zip(actual.peaks.iter()).enumerate() {
        if expected != found {
            return RegenerationReport {
                status: RegenerationStatus::Mismatch(Divergence::Peak {
                    index,
                    expected: *expected,
                    actual: *found,
                }),
                actual: Some(actual),
            };
        }
    }

    RegenerationReport {
        status: RegenerationStatus::Verified,
        actual: Some(actual),
    }
}

pub async fn regenerate<S: OrderedRecordSource + ?Sized>(
    source: &S,
    checkpoint: &CheckpointBinding,
    limits: &RegenerationLimits,
) -> RegenerationReport {
    if let Err(reason) = checkpoint.validate() {
        return RegenerationReport {
            status: RegenerationStatus::Refused(reason),
            actual: None,
        };
    }
    if checkpoint.leaf_count > limits.max_leaf_count {
        return RegenerationReport {
            status: RegenerationStatus::Refused(RefusalReason::LimitExceeded),
            actual: None,
        };
    }

    let records = match source
        .prefix(
            &checkpoint.tenant_id,
            &checkpoint.stream_id,
            checkpoint.leaf_count,
        )
        .await
    {
        Ok(records) => records,
        Err(error) => {
            return RegenerationReport {
                status: RegenerationStatus::Incomplete(IncompleteReason::Source(error.0)),
                actual: None,
            }
        }
    };

    verify_checkpoint(checkpoint, &records)
}

pub async fn regenerate_anchored<S: OrderedRecordSource + ?Sized>(
    source: &S,
    checkpoint: &AnchoredCheckpoint,
    limits: &RegenerationLimits,
) -> RegenerationReport {
    regenerate(source, checkpoint.binding(), limits).await
}

/// Executa restauração Point-in-Time Recovery (PITR) determinística para `target_checkpoint`,
/// recortando o prefixo exato `..target_checkpoint.leaf_count` de `backup_records` e
/// validando integridade criptográfica MMR em modo estritamente fail-closed.
pub fn restore_point_in_time(
    backup_records: &[SequencedRecord],
    target_checkpoint: &CheckpointBinding,
) -> Result<Vec<SequencedRecord>, PitrError> {
    if let Err(reason) = target_checkpoint.validate() {
        return Err(PitrError {
            code: ERR_DB_ASI_RECOVERY_DIVERGENCE,
            status: RegenerationStatus::Refused(reason),
            detail: "checkpoint alvo inválido para restauração PITR".into(),
        });
    }

    let target_len = usize::try_from(target_checkpoint.leaf_count).map_err(|_| PitrError {
        code: ERR_DB_ASI_RECOVERY_DIVERGENCE,
        status: RegenerationStatus::Refused(RefusalReason::LimitExceeded),
        detail: format!(
            "leaf_count {} excede limite local para restauração PITR",
            target_checkpoint.leaf_count
        ),
    })?;

    if backup_records.len() < target_len {
        return Err(PitrError {
            code: ERR_DB_ASI_RECOVERY_DIVERGENCE,
            status: RegenerationStatus::Incomplete(IncompleteReason::MissingLeaves {
                expected: target_checkpoint.leaf_count,
                actual: backup_records.len() as u64,
            }),
            detail: format!(
                "backup incompleto para PITR: esperado {} registros, recebido {}",
                target_checkpoint.leaf_count,
                backup_records.len()
            ),
        });
    }

    let prefix = &backup_records[..target_len];
    let report = verify_checkpoint(target_checkpoint, prefix);
    if report.status != RegenerationStatus::Verified {
        return Err(PitrError {
            code: ERR_DB_ASI_RECOVERY_DIVERGENCE,
            status: report.status,
            detail: "backup adulterado ou divergente do checkpoint alvo no PITR".into(),
        });
    }

    Ok(prefix.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(hex: &str) -> Digest32 {
        assert_eq!(hex.len(), 64);
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        Digest32(bytes)
    }

    fn leaf(value: u8) -> Digest32 {
        let mut bytes = [0u8; 32];
        bytes[31] = value;
        Digest32(bytes)
    }

    fn records() -> Vec<SequencedRecord> {
        (1..=7)
            .map(|value| SequencedRecord {
                append_sequence: value as u64,
                record_hash: leaf(value),
            })
            .collect()
    }

    fn checkpoint() -> CheckpointBinding {
        let hashes: Vec<Digest32> = records().iter().map(|r| r.record_hash).collect();
        let snapshot = rebuild(&hashes).unwrap();
        CheckpointBinding {
            tenant_id: "tenant-a".into(),
            stream_id: "stream-a".into(),
            leaf_count: snapshot.leaf_count,
            mmr_size: snapshot.mmr_size,
            root: snapshot.root,
            peaks: snapshot.peaks,
            profile_digest: digest(PROFILE_DIGEST_HEX),
            covered_up_to: leaf(7),
        }
    }

    #[test]
    fn rebuild_matches_golden_vector() {
        let hashes: Vec<Digest32> = records().iter().map(|r| r.record_hash).collect();
        let snapshot = rebuild(&hashes).unwrap();

        let mut expected = Mmr::new();
        for hash in &hashes {
            expected.append(hash.0);
        }
        assert_eq!(snapshot.leaf_count, 7);
        assert_eq!(snapshot.mmr_size, 11);
        assert_eq!(snapshot.root, Digest32(expected.root()));
        assert_eq!(
            snapshot.peaks,
            expected
                .peaks()
                .into_iter()
                .map(Digest32)
                .collect::<Vec<_>>()
        );
        // Prova de inclusão AKG-MMR-v2 gerada pelo Mmr verifica contra a raiz do checkpoint.
        let proof = expected.generate_proof(3).unwrap();
        assert!(arkhe_mmr::verify_inclusion_proof(
            &hashes[3].0,
            &proof,
            &snapshot.root.0
        ));
    }

    #[test]
    fn rebuild_matches_other_golden_roots() {
        for leaf_count in [1u8, 3, 4, 5, 7] {
            let hashes: Vec<Digest32> = (1..=leaf_count).map(leaf).collect();
            let mut expected = Mmr::new();
            for hash in &hashes {
                expected.append(hash.0);
            }
            let snapshot = rebuild(&hashes).unwrap();
            assert_eq!(snapshot.root, Digest32(expected.root()));
            assert_eq!(snapshot.mmr_size, expected.node_count() as u64);
        }
    }

    #[test]
    fn verify_accepts_matching_checkpoint() {
        assert_eq!(
            verify_checkpoint(&checkpoint(), &records()).status,
            RegenerationStatus::Verified
        );
    }

    #[test]
    fn verify_rejects_tampered_leaf() {
        let mut records = records();
        records[4].record_hash = leaf(99);

        assert!(matches!(
            verify_checkpoint(&checkpoint(), &records).status,
            RegenerationStatus::Mismatch(Divergence::Root { .. })
        ));
    }

    #[test]
    fn verify_rejects_tampered_root() {
        let mut checkpoint = checkpoint();
        checkpoint.root =
            digest("0000000000000000000000000000000000000000000000000000000000000000");

        assert!(matches!(
            verify_checkpoint(&checkpoint, &records()).status,
            RegenerationStatus::Mismatch(Divergence::Root { .. })
        ));
    }

    #[test]
    fn verify_rejects_reordered_records() {
        let mut records = records();
        records.swap(0, 1);

        assert_eq!(
            verify_checkpoint(&checkpoint(), &records).status,
            RegenerationStatus::Incomplete(IncompleteReason::SequenceNotIncreasing { index: 1 })
        );
    }

    #[test]
    fn verify_rejects_missing_records() {
        let records = &records()[..6];

        assert_eq!(
            verify_checkpoint(&checkpoint(), records).status,
            RegenerationStatus::Incomplete(IncompleteReason::MissingLeaves {
                expected: 7,
                actual: 6,
            })
        );
    }

    #[test]
    fn verify_refuses_wrong_profile() {
        let mut checkpoint = checkpoint();
        checkpoint.profile_digest =
            digest("0000000000000000000000000000000000000000000000000000000000000000");

        assert_eq!(
            verify_checkpoint(&checkpoint, &records()).status,
            RegenerationStatus::Refused(RefusalReason::ProfileMismatch)
        );
    }

    #[test]
    fn verify_refuses_empty_checkpoint() {
        let mut checkpoint = checkpoint();
        checkpoint.leaf_count = 0;

        assert_eq!(
            verify_checkpoint(&checkpoint, &records()).status,
            RegenerationStatus::Refused(RefusalReason::EmptyCheckpoint)
        );
    }

    #[test]
    fn verify_rejects_tampered_covered_hash() {
        let mut checkpoint = checkpoint();
        checkpoint.covered_up_to = leaf(6);

        assert!(matches!(
            verify_checkpoint(&checkpoint, &records()).status,
            RegenerationStatus::Mismatch(Divergence::CoveredUpTo { .. })
        ));
    }

    #[test]
    fn verify_rejects_duplicate_record_hash() {
        let mut records = records();
        records[6].record_hash = records[5].record_hash;
        records[6].append_sequence = 8;

        assert_eq!(
            verify_checkpoint(&checkpoint(), &records).status,
            RegenerationStatus::Incomplete(IncompleteReason::DuplicateRecordHash { index: 6 })
        );
    }

    struct StaticSource(Vec<SequencedRecord>);

    #[async_trait]
    impl OrderedRecordSource for StaticSource {
        async fn prefix(
            &self,
            _tenant_id: &str,
            _stream_id: &str,
            limit: u64,
        ) -> Result<Vec<SequencedRecord>, SourceError> {
            Ok(self.0.iter().take(limit as usize).copied().collect())
        }
    }

    #[tokio::test]
    async fn regenerate_verifies_ordered_source() {
        let source = StaticSource(records());
        let report = regenerate(&source, &checkpoint(), &RegenerationLimits::default()).await;
        assert_eq!(report.status, RegenerationStatus::Verified);
    }

    #[tokio::test]
    async fn regenerate_refuses_limit_before_reading() {
        let source = StaticSource(records());
        let limits = RegenerationLimits { max_leaf_count: 6 };

        let report = regenerate(&source, &checkpoint(), &limits).await;
        assert_eq!(
            report.status,
            RegenerationStatus::Refused(RefusalReason::LimitExceeded)
        );
    }

    struct AcceptingAnchor;

    #[async_trait]
    impl CheckpointAnchor for AcceptingAnchor {
        async fn verify(&self, _checkpoint: &CheckpointBinding) -> Result<(), AnchorError> {
            Ok(())
        }
    }

    struct RejectingAnchor;

    #[async_trait]
    impl CheckpointAnchor for RejectingAnchor {
        async fn verify(&self, _checkpoint: &CheckpointBinding) -> Result<(), AnchorError> {
            Err(AnchorError("anchor mismatch".into()))
        }
    }

    #[tokio::test]
    async fn anchored_checkpoint_requires_anchor_acceptance() {
        let anchored = anchor_checkpoint(checkpoint(), &AcceptingAnchor)
            .await
            .unwrap();
        assert_eq!(anchored.binding(), &checkpoint());

        let error = anchor_checkpoint(checkpoint(), &RejectingAnchor)
            .await
            .unwrap_err();
        assert_eq!(error, AnchorError("anchor mismatch".into()));
    }

    #[tokio::test]
    async fn regenerate_anchored_uses_verified_binding() {
        let anchored = anchor_checkpoint(checkpoint(), &AcceptingAnchor)
            .await
            .unwrap();
        let source = StaticSource(records());

        let report = regenerate_anchored(&source, &anchored, &RegenerationLimits::default()).await;
        assert_eq!(report.status, RegenerationStatus::Verified);
    }

    fn deterministic_leaf(index: u64) -> Digest32 {
        Digest32::blake3(b"AKG:TEST:MMR-LEAF:v1\0", &index.to_le_bytes())
    }

    #[test]
    fn advance_peaks_matches_rebuild_bit_for_bit_1_to_2048() {
        let mut mmr = Mmr::new();
        let mut hashes = Vec::with_capacity(2048);
        let mut prev_leaf_count = 0u64;
        let mut prev_peaks: Vec<Digest32> = Vec::new();

        for n in 1..=2048u64 {
            let new_leaf = deterministic_leaf(n - 1);
            let snap = advance_peaks(prev_leaf_count, &prev_peaks, new_leaf)
                .expect("advance_peaks must succeed");
            let batch_snap = advance_peaks_batch(prev_leaf_count, &prev_peaks, &[new_leaf])
                .expect("advance_peaks_batch must succeed");
            assert_eq!(snap, batch_snap);

            mmr.append(new_leaf.0);
            hashes.push(new_leaf);

            assert_eq!(snap.leaf_count, n);
            assert_eq!(snap.mmr_size, mmr.node_count() as u64);
            assert_eq!(snap.root, Digest32(mmr.root()));
            let expected_peaks: Vec<Digest32> = mmr.peaks().into_iter().map(Digest32).collect();
            assert_eq!(snap.peaks, expected_peaks);

            // Spot-check against full rebuild() on every leaf up to 256 and boundaries up to 2048.
            let check_rebuild =
                n <= 256 || n >= 2040 || n % 31 == 0 || (n & (n - 1)) == 0 || ((n + 1) & n) == 0;
            if check_rebuild {
                let rebuilt = rebuild(&hashes).expect("rebuild must succeed");
                assert_eq!(snap, rebuilt, "advance_peaks != rebuild at leaf_count={n}");
            }

            prev_leaf_count = snap.leaf_count;
            prev_peaks = snap.peaks;
        }
    }

    #[test]
    fn advance_peaks_batch_matches_rebuild_for_multi_leaf_delta_batches() {
        let all_leaves: Vec<Digest32> = (0..2048u64).map(deterministic_leaf).collect();
        let batch_sizes = [1usize, 2, 3, 5, 7, 8, 13, 16, 31, 32, 64, 127, 255, 513];

        for &batch in &batch_sizes {
            let mut prev_count = 0u64;
            let mut prev_peaks: Vec<Digest32> = Vec::new();
            let mut offset = 0usize;
            while offset < all_leaves.len() {
                let end = (offset + batch).min(all_leaves.len());
                let snap =
                    advance_peaks_batch(prev_count, &prev_peaks, &all_leaves[offset..end]).unwrap();
                let full = rebuild(&all_leaves[..end]).unwrap();
                assert_eq!(
                    snap, full,
                    "batch={batch} mismatch at offset={offset}..{end}"
                );
                prev_count = snap.leaf_count;
                prev_peaks = snap.peaks;
                offset = end;
            }
        }
    }

    #[test]
    fn advance_peaks_handles_zero_delta_and_rejects_invalid_inputs() {
        let hashes: Vec<Digest32> = (1..=7).map(leaf).collect();
        let full = rebuild(&hashes).unwrap();
        let same = advance_peaks_batch(full.leaf_count, &full.peaks, &[]).unwrap();
        assert_eq!(same, full);

        assert_eq!(
            advance_peaks_batch(0, &[], &[]),
            Err(RegenerationStatus::Refused(RefusalReason::EmptyCheckpoint))
        );
        assert_eq!(
            advance_peaks_batch(7, &full.peaks[..2], &[leaf(8)]),
            Err(RegenerationStatus::Refused(
                RefusalReason::PeakCountMismatch
            ))
        );
        assert_eq!(
            advance_peaks(0, &[leaf(1)], leaf(2)).unwrap_err(),
            RegenerationStatus::Refused(RefusalReason::PeakCountMismatch)
        );
        assert_eq!(
            advance_peaks(3, &[leaf(1)], leaf(2)).unwrap_err(),
            RegenerationStatus::Refused(RefusalReason::PeakCountMismatch)
        );
    }

    #[test]
    fn rebuild_with_proof_matches_rebuild_and_from_raw_leaves_bit_for_bit() {
        for &leaf_count in &[1usize, 2, 3, 4, 5, 7, 8, 15, 16, 31, 64, 127] {
            let hashes: Vec<Digest32> = (0..leaf_count as u64).map(deterministic_leaf).collect();
            let expected_snapshot = rebuild(&hashes).expect("rebuild deve suceder");

            let raw_leaves: Vec<Vec<u8>> = hashes.iter().map(|h| h.0.to_vec()).collect();
            let expected_mmr = Mmr::from_raw_leaves(&raw_leaves);
            let expected_root = expected_mmr.root();

            let indices = [0usize, leaf_count / 2, leaf_count - 1];
            for &idx in &indices {
                let (snapshot, proof) =
                    rebuild_with_proof(&hashes, idx).expect("rebuild_with_proof deve suceder");
                let expected_proof = expected_mmr
                    .generate_proof(idx)
                    .expect("generate_proof de referência deve suceder");

                assert_eq!(
                    snapshot, expected_snapshot,
                    "snapshot divergiu em leaf_count={leaf_count}, idx={idx}"
                );
                assert_eq!(
                    snapshot.root.0, expected_root,
                    "root divergiu em leaf_count={leaf_count}, idx={idx}"
                );
                assert_eq!(
                    proof, expected_proof,
                    "proof divergiu em leaf_count={leaf_count}, idx={idx}"
                );
                arkhe_mmr::verify_inclusion_proof_bytes_checked(
                    &hashes[idx].0,
                    &proof,
                    &snapshot.root.0,
                )
                .expect("prova gerada por rebuild_with_proof deve verificar offline");
            }
        }
    }

    #[test]
    fn rebuild_with_proof_refuses_empty_and_out_of_bounds() {
        assert_eq!(
            rebuild_with_proof(&[], 0),
            Err(RegenerationStatus::Refused(RefusalReason::EmptyCheckpoint))
        );

        let hashes: Vec<Digest32> = (1..=5).map(leaf).collect();
        assert_eq!(
            rebuild_with_proof(&hashes, 5),
            Err(RegenerationStatus::Refused(
                RefusalReason::LeafIndexOutOfBounds { index: 5, len: 5 }
            ))
        );
        assert_eq!(
            rebuild_with_proof(&hashes, usize::MAX),
            Err(RegenerationStatus::Refused(
                RefusalReason::LeafIndexOutOfBounds {
                    index: usize::MAX,
                    len: 5,
                }
            ))
        );
    }

    #[test]
    fn pitr_restores_exact_target_state_and_rejects_single_byte_tampered_backup() {
        let full_backup = records();
        let target_len = 4usize;
        let target_prefix = &full_backup[..target_len];
        let target_hashes: Vec<Digest32> = target_prefix.iter().map(|r| r.record_hash).collect();
        let target_snapshot =
            rebuild(&target_hashes).expect("rebuild do prefixo alvo deve suceder");
        let target_checkpoint = CheckpointBinding {
            tenant_id: "tenant-pitr".into(),
            stream_id: "stream-pitr".into(),
            leaf_count: target_snapshot.leaf_count,
            mmr_size: target_snapshot.mmr_size,
            root: target_snapshot.root,
            peaks: target_snapshot.peaks,
            profile_digest: digest(PROFILE_DIGEST_HEX),
            covered_up_to: target_prefix.last().unwrap().record_hash,
        };

        // 1. PITR restaura exatamente o estado do ponto alvo, descartando registros posteriores.
        let restored = restore_point_in_time(&full_backup, &target_checkpoint)
            .expect("PITR válido deve restaurar o prefixo exato do checkpoint alvo");
        assert_eq!(restored, target_prefix);

        let assert_pitr_err = |err: PitrError, case: &str| {
            assert_eq!(
                err.code, ERR_DB_ASI_RECOVERY_DIVERGENCE,
                "caso {case}: código de erro inesperado"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("FAIL_CLOSED") && msg.contains(ERR_DB_ASI_RECOVERY_DIVERGENCE),
                "caso {case}: mensagem deve conter FAIL_CLOSED e {ERR_DB_ASI_RECOVERY_DIVERGENCE}, recebido: {msg}"
            );
        };

        // 2. Adulteração de 1 byte em folha intermediária do prefixo alvo deve falhar fechado.
        let mut tampered_mid = full_backup.clone();
        tampered_mid[1].record_hash.0[0] ^= 0x01;
        let err = restore_point_in_time(&tampered_mid, &target_checkpoint)
            .expect_err("backup com 1 byte adulterado no meio do prefixo deve falhar fechado");
        assert!(matches!(err.status, RegenerationStatus::Mismatch(_)));
        assert_pitr_err(err, "single_byte_tampered_mid_leaf");

        // 3. Adulteração de 1 byte na última folha do prefixo (covered_up_to) deve falhar fechado.
        let mut tampered_last = full_backup.clone();
        tampered_last[target_len - 1].record_hash.0[31] ^= 0x01;
        let err = restore_point_in_time(&tampered_last, &target_checkpoint)
            .expect_err("backup com 1 byte adulterado na folha covered_up_to deve falhar fechado");
        assert!(matches!(
            err.status,
            RegenerationStatus::Mismatch(Divergence::CoveredUpTo { .. })
        ));
        assert_pitr_err(err, "single_byte_tampered_covered_up_to");

        // 4. Backup truncado (menos folhas que target_checkpoint.leaf_count) deve falhar fechado.
        let err = restore_point_in_time(&full_backup[..target_len - 1], &target_checkpoint)
            .expect_err("backup truncado abaixo de leaf_count deve falhar fechado");
        assert!(matches!(
            err.status,
            RegenerationStatus::Incomplete(IncompleteReason::MissingLeaves {
                expected: 4,
                actual: 3,
            })
        ));
        assert_pitr_err(err, "truncated_backup");

        // 5. Checkpoint alvo inválido (leaf_count == 0) deve falhar fechado.
        let mut invalid_checkpoint = target_checkpoint.clone();
        invalid_checkpoint.leaf_count = 0;
        let err = restore_point_in_time(&full_backup, &invalid_checkpoint)
            .expect_err("checkpoint alvo inválido deve falhar fechado");
        assert_eq!(
            err.status,
            RegenerationStatus::Refused(RefusalReason::EmptyCheckpoint)
        );
        assert_pitr_err(err, "invalid_target_checkpoint");
    }
}
