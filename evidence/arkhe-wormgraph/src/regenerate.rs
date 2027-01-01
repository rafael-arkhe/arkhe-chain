use arkhe_core::Digest32;
pub use arkhe_mmr::PROFILE_DIGEST_HEX;
use arkhe_mmr::{InclusionProof, Mmr};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;

pub const DEFAULT_STREAM_ID: &str = "wormgraph";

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Código canônico de violação fail-closed de divergência na recuperação PITR (`DB-ASI-I13` / `TM-DB-18`).
pub const ERR_DB_ASI_RECOVERY_DIVERGENCE: &str = "ERR_DB_ASI_RECOVERY_DIVERGENCE";

/// Versão de schema canônica do payload serializado de backup PITR em disco.
pub const PITR_BACKUP_SCHEMA_VERSION: &str = "arkhe.wormgraph.pitr-backup.v1";

/// Versão de schema canônica do manifesto criptográfico de backup PITR (`SHA-256` + `BLAKE3`).
pub const PITR_BACKUP_MANIFEST_SCHEMA_VERSION: &str = "arkhe.wormgraph.pitr-backup-manifest.v1";

/// Erros determinísticos fail-closed da restauração Point-in-Time (`DB-T24`) e do envelope
/// de backup serializado em disco com manifesto `SHA-256`/`BLAKE3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PitrError {
    /// Alvo `append_sequence` fora dos limites do histórico verificado no backup.
    TargetSequenceOutOfRange {
        target_sequence: u64,
        available_max_sequence: Option<u64>,
    },
    /// Divergência de integridade MMR/checkpoint detectada durante verificação ou PITR.
    RecoveryDivergence(RegenerationStatus),
    /// Erro de I/O ao gravar ou ler backup/manifesto em disco.
    Io(String),
    /// Formato, schema ou metadado inválido no arquivo de backup ou no manifesto.
    InvalidFormat(String),
    /// Divergência de digest `SHA-256` ou `BLAKE3` nos bytes serializados do backup em disco.
    BackupDigestMismatch {
        algorithm: &'static str,
        expected: String,
        actual: String,
    },
}

impl fmt::Display for PitrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TargetSequenceOutOfRange {
                target_sequence,
                available_max_sequence,
            } => write!(
                f,
                "FAIL_CLOSED: {ERR_DB_ASI_RECOVERY_DIVERGENCE}: sequência alvo PITR {target_sequence} fora da faixa disponível ({available_max_sequence:?})"
            ),
            Self::RecoveryDivergence(status) => write!(
                f,
                "FAIL_CLOSED: {ERR_DB_ASI_RECOVERY_DIVERGENCE}: divergência de integridade na restauração PITR: {status:?}"
            ),
            Self::Io(msg) => write!(
                f,
                "FAIL_CLOSED: {ERR_DB_ASI_RECOVERY_DIVERGENCE}: erro de I/O no backup PITR: {msg}"
            ),
            Self::InvalidFormat(msg) => write!(
                f,
                "FAIL_CLOSED: {ERR_DB_ASI_RECOVERY_DIVERGENCE}: formato inválido no backup/manifesto PITR: {msg}"
            ),
            Self::BackupDigestMismatch {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "FAIL_CLOSED: {ERR_DB_ASI_RECOVERY_DIVERGENCE}: digest {algorithm} divergente no backup PITR (esperado={expected}, obtido={actual})"
            ),
        }
    }
}

impl std::error::Error for PitrError {}

/// Resultado verificado de uma restauração Point-in-Time (`restore_point_in_time`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitrRestoreResult {
    pub target_sequence: u64,
    pub restored_records: Vec<SequencedRecord>,
    pub snapshot: MmrSnapshot,
    pub covered_up_to: Digest32,
}

/// Envelope serializado em disco contendo o checkpoint autoritativo e os registros sequenciados
/// de um snapshot de backup do `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerializedPitrBackup {
    pub schema_version: String,
    pub checkpoint: CheckpointBinding,
    pub records: Vec<SequencedRecord>,
}

/// Manifesto criptográfico (`SHA-256` e `BLAKE3`) dos bytes exatos serializados em disco
/// para o arquivo de backup PITR (`TM-DB-18` / `DB-ASI-I13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PitrBackupManifest {
    pub schema_version: String,
    pub payload_bytes: u64,
    pub sha256_hex: String,
    pub blake3_hex: String,
    pub checkpoint_root_hex: String,
    pub leaf_count: u64,
}

fn compute_backup_digests(raw_bytes: &[u8]) -> (String, String) {
    let sha256_hex = hex::encode(Sha256::digest(raw_bytes));
    let blake3_hex = blake3::hash(raw_bytes).to_hex().to_string();
    (sha256_hex, blake3_hex)
}

fn write_bytes_fsync(path: &Path, bytes: &[u8]) -> Result<(), PitrError> {
    use std::io::Write;
    let mut file = std::fs::File::create(path)
        .map_err(|e| PitrError::Io(format!("falha ao criar '{}': {e}", path.display())))?;
    file.write_all(bytes)
        .map_err(|e| PitrError::Io(format!("falha ao gravar '{}': {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| PitrError::Io(format!("falha ao sincronizar '{}': {e}", path.display())))?;
    Ok(())
}

/// Executa restauração Point-in-Time (`DB-T24`) para `target_append_sequence` após verificar
/// integralmente o backup contra `backup_checkpoint` e, opcionalmente, contra
/// `expected_target_checkpoint`.
pub fn restore_point_in_time(
    backup_checkpoint: &CheckpointBinding,
    backup_records: &[SequencedRecord],
    target_append_sequence: u64,
    expected_target_checkpoint: Option<&CheckpointBinding>,
) -> Result<PitrRestoreResult, PitrError> {
    let full_report = verify_checkpoint(backup_checkpoint, backup_records);
    if full_report.status != RegenerationStatus::Verified {
        return Err(PitrError::RecoveryDivergence(full_report.status));
    }

    let first_seq = backup_records
        .first()
        .expect("backup verificado contém ao menos 1 registro")
        .append_sequence;
    let max_seq = backup_records
        .last()
        .expect("backup verificado contém ao menos 1 registro")
        .append_sequence;

    if target_append_sequence == 0
        || target_append_sequence < first_seq
        || target_append_sequence > max_seq
    {
        return Err(PitrError::TargetSequenceOutOfRange {
            target_sequence: target_append_sequence,
            available_max_sequence: Some(max_seq),
        });
    }

    let restored_records: Vec<SequencedRecord> = backup_records
        .iter()
        .copied()
        .take_while(|record| record.append_sequence <= target_append_sequence)
        .collect();
    if restored_records.is_empty() {
        return Err(PitrError::TargetSequenceOutOfRange {
            target_sequence: target_append_sequence,
            available_max_sequence: Some(max_seq),
        });
    }

    if let Some(target_cp) = expected_target_checkpoint {
        let target_report = verify_checkpoint(target_cp, &restored_records);
        if target_report.status != RegenerationStatus::Verified {
            return Err(PitrError::RecoveryDivergence(target_report.status));
        }
    }

    let record_hashes: Vec<Digest32> = restored_records.iter().map(|r| r.record_hash).collect();
    let snapshot = rebuild(&record_hashes).map_err(PitrError::RecoveryDivergence)?;
    let covered_up_to = restored_records
        .last()
        .expect("prefixo restaurado não vazio")
        .record_hash;

    Ok(PitrRestoreResult {
        target_sequence: target_append_sequence,
        restored_records,
        snapshot,
        covered_up_to,
    })
}

/// Serializa o backup verificado em `backup_path` e grava seu manifesto `SHA-256`/`BLAKE3`
/// em `manifest_path` com `sync_all`.
pub fn write_pitr_backup_with_manifest(
    backup_path: &Path,
    manifest_path: &Path,
    checkpoint: &CheckpointBinding,
    records: &[SequencedRecord],
) -> Result<PitrBackupManifest, PitrError> {
    let report = verify_checkpoint(checkpoint, records);
    if report.status != RegenerationStatus::Verified {
        return Err(PitrError::RecoveryDivergence(report.status));
    }

    let envelope = SerializedPitrBackup {
        schema_version: PITR_BACKUP_SCHEMA_VERSION.to_owned(),
        checkpoint: checkpoint.clone(),
        records: records.to_vec(),
    };
    let payload_bytes = serde_json::to_vec(&envelope)
        .map_err(|e| PitrError::InvalidFormat(format!("falha ao serializar backup PITR: {e}")))?;
    let (sha256_hex, blake3_hex) = compute_backup_digests(&payload_bytes);

    let manifest = PitrBackupManifest {
        schema_version: PITR_BACKUP_MANIFEST_SCHEMA_VERSION.to_owned(),
        payload_bytes: payload_bytes.len() as u64,
        sha256_hex,
        blake3_hex,
        checkpoint_root_hex: checkpoint.root.to_hex(),
        leaf_count: checkpoint.leaf_count,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| {
        PitrError::InvalidFormat(format!("falha ao serializar manifesto PITR: {e}"))
    })?;

    write_bytes_fsync(backup_path, &payload_bytes)?;
    write_bytes_fsync(manifest_path, &manifest_bytes)?;
    Ok(manifest)
}

/// Carrega o manifesto e os bytes brutos do backup em disco, validando `SHA-256` e `BLAKE3`
/// antes da desserialização JSON estrita F0.1 (`arkhe-strict-json` + `deny_unknown_fields`).
pub fn load_and_verify_pitr_backup(
    backup_path: &Path,
    manifest_path: &Path,
) -> Result<SerializedPitrBackup, PitrError> {
    let manifest_bytes = std::fs::read(manifest_path).map_err(|e| {
        PitrError::Io(format!(
            "falha ao ler manifesto '{}': {e}",
            manifest_path.display()
        ))
    })?;
    let manifest: PitrBackupManifest = arkhe_strict_json::from_slice_strict(
        &manifest_bytes,
        arkhe_strict_json::DEFAULT_MAX_JSON_DEPTH,
    )
    .map_err(|e| PitrError::InvalidFormat(format!("manifesto PITR inválido ou malformado: {e}")))?;
    if manifest.schema_version != PITR_BACKUP_MANIFEST_SCHEMA_VERSION {
        return Err(PitrError::InvalidFormat(format!(
            "schema_version do manifesto PITR divergente: esperado '{}', obtido '{}'",
            PITR_BACKUP_MANIFEST_SCHEMA_VERSION, manifest.schema_version
        )));
    }

    let raw_backup = std::fs::read(backup_path).map_err(|e| {
        PitrError::Io(format!(
            "falha ao ler arquivo de backup '{}': {e}",
            backup_path.display()
        ))
    })?;
    let (actual_sha256, actual_blake3) = compute_backup_digests(&raw_backup);
    if actual_sha256 != manifest.sha256_hex {
        return Err(PitrError::BackupDigestMismatch {
            algorithm: "SHA-256",
            expected: manifest.sha256_hex,
            actual: actual_sha256,
        });
    }
    if actual_blake3 != manifest.blake3_hex {
        return Err(PitrError::BackupDigestMismatch {
            algorithm: "BLAKE3",
            expected: manifest.blake3_hex,
            actual: actual_blake3,
        });
    }
    if raw_backup.len() as u64 != manifest.payload_bytes {
        return Err(PitrError::InvalidFormat(format!(
            "tamanho do backup PITR divergente: esperado {}, obtido {}",
            manifest.payload_bytes,
            raw_backup.len()
        )));
    }

    let backup: SerializedPitrBackup = arkhe_strict_json::from_slice_strict(
        &raw_backup,
        arkhe_strict_json::DEFAULT_MAX_JSON_DEPTH,
    )
    .map_err(|e| {
        PitrError::InvalidFormat(format!(
            "payload de backup PITR inválido ou malformado: {e}"
        ))
    })?;
    if backup.schema_version != PITR_BACKUP_SCHEMA_VERSION {
        return Err(PitrError::InvalidFormat(format!(
            "schema_version do backup PITR divergente: esperado '{}', obtido '{}'",
            PITR_BACKUP_SCHEMA_VERSION, backup.schema_version
        )));
    }
    if backup.checkpoint.root.to_hex() != manifest.checkpoint_root_hex
        || backup.checkpoint.leaf_count != manifest.leaf_count
    {
        return Err(PitrError::InvalidFormat(format!(
            "metadados do checkpoint no backup (root={}, leaf_count={}) divergem do manifesto (root={}, leaf_count={})",
            backup.checkpoint.root.to_hex(),
            backup.checkpoint.leaf_count,
            manifest.checkpoint_root_hex,
            manifest.leaf_count
        )));
    }
    Ok(backup)
}

/// Carrega e valida o backup serializado em disco com manifesto `SHA-256`/`BLAKE3` e executa
/// a restauração Point-in-Time (`DB-T24`) para `target_append_sequence`.
pub fn restore_point_in_time_from_backup_file(
    backup_path: &Path,
    manifest_path: &Path,
    target_append_sequence: u64,
    expected_target_checkpoint: Option<&CheckpointBinding>,
) -> Result<PitrRestoreResult, PitrError> {
    let backup = load_and_verify_pitr_backup(backup_path, manifest_path)?;
    restore_point_in_time(
        &backup.checkpoint,
        &backup.records,
        target_append_sequence,
        expected_target_checkpoint,
    )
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
    fn pitr_restores_exact_state_and_rejects_one_byte_corrupted_serialized_backup() {
        let all_records = records();
        let full_checkpoint = checkpoint();

        let target_seq = 4u64;
        let expected_hashes: Vec<Digest32> =
            all_records[..4].iter().map(|r| r.record_hash).collect();
        let expected_snapshot =
            rebuild(&expected_hashes).expect("rebuild do ponto alvo deve suceder");
        let target_checkpoint = CheckpointBinding {
            tenant_id: full_checkpoint.tenant_id.clone(),
            stream_id: full_checkpoint.stream_id.clone(),
            leaf_count: expected_snapshot.leaf_count,
            mmr_size: expected_snapshot.mmr_size,
            root: expected_snapshot.root,
            peaks: expected_snapshot.peaks.clone(),
            profile_digest: full_checkpoint.profile_digest,
            covered_up_to: leaf(4),
        };

        let unique_id = format!(
            "arkhe-wormgraph-pitr-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("relógio do sistema após UNIX_EPOCH")
                .as_nanos()
        );
        let backup_path = std::env::temp_dir().join(format!("{unique_id}.backup.json"));
        let manifest_path = std::env::temp_dir().join(format!("{unique_id}.manifest.json"));

        // 1. Grava backup serializado em disco com manifesto SHA-256 + BLAKE3.
        let manifest = write_pitr_backup_with_manifest(
            &backup_path,
            &manifest_path,
            &full_checkpoint,
            &all_records,
        )
        .expect("gravação de backup PITR com manifesto deve suceder");
        assert_eq!(manifest.schema_version, PITR_BACKUP_MANIFEST_SCHEMA_VERSION);
        assert_eq!(manifest.leaf_count, full_checkpoint.leaf_count);
        assert_eq!(manifest.checkpoint_root_hex, full_checkpoint.root.to_hex());
        assert_eq!(manifest.sha256_hex.len(), 64);
        assert_eq!(manifest.blake3_hex.len(), 64);

        // 2. Restauração PITR íntegra a partir do arquivo serializado restaura exatamente seq 1..=4.
        let restored = restore_point_in_time_from_backup_file(
            &backup_path,
            &manifest_path,
            target_seq,
            Some(&target_checkpoint),
        )
        .expect("restauração PITR íntegra deve suceder");
        assert_eq!(restored.target_sequence, target_seq);
        assert_eq!(restored.restored_records, all_records[..4]);
        assert_eq!(restored.snapshot, expected_snapshot);
        assert_eq!(restored.covered_up_to, leaf(4));

        // 3. Sequência alvo fora da faixa disponível deve ser rejeitada fail-closed.
        assert!(matches!(
            restore_point_in_time(&full_checkpoint, &all_records, 0, None),
            Err(PitrError::TargetSequenceOutOfRange {
                target_sequence: 0,
                available_max_sequence: Some(7),
            })
        ));
        assert!(matches!(
            restore_point_in_time(&full_checkpoint, &all_records, 99, None),
            Err(PitrError::TargetSequenceOutOfRange {
                target_sequence: 99,
                available_max_sequence: Some(7),
            })
        ));

        // 4. Adulteração de folha MMR em memória (mesmo após o ponto alvo) deve ser rejeitada fail-closed.
        let mut tampered_records = all_records.clone();
        tampered_records[5].record_hash.0[0] ^= 0x01;
        let mem_err = restore_point_in_time(&full_checkpoint, &tampered_records, target_seq, None)
            .expect_err("folha MMR adulterada em memória deve falhar fechado na restauração PITR");
        assert!(
            matches!(
                mem_err,
                PitrError::RecoveryDivergence(RegenerationStatus::Mismatch(
                    Divergence::Root { .. }
                ))
            ),
            "esperado RecoveryDivergence(Mismatch(Root)), obtido: {mem_err:?}"
        );
        assert!(mem_err.to_string().contains(ERR_DB_ASI_RECOVERY_DIVERGENCE));

        // 5. Corrupção de exatamente 1 byte sobre os bytes serializados do arquivo de backup em disco.
        let original_bytes = std::fs::read(&backup_path).expect("leitura do backup serializado");
        let mut corrupted_bytes = original_bytes.clone();
        let flip_idx = corrupted_bytes.len() / 2;
        corrupted_bytes[flip_idx] ^= 0x01;
        std::fs::write(&backup_path, &corrupted_bytes)
            .expect("gravação do backup com 1 byte corrompido");

        let disk_err = restore_point_in_time_from_backup_file(
            &backup_path,
            &manifest_path,
            target_seq,
            Some(&target_checkpoint),
        )
        .expect_err("corrupção de 1 byte no backup serializado em disco deve falhar fechado");
        assert!(
            matches!(
                disk_err,
                PitrError::BackupDigestMismatch {
                    algorithm: "SHA-256",
                    ..
                }
            ),
            "esperado BackupDigestMismatch(SHA-256), obtido: {disk_err:?}"
        );
        assert!(disk_err
            .to_string()
            .contains(ERR_DB_ASI_RECOVERY_DIVERGENCE));

        // 6. Mesmo atualizando apenas SHA-256 no manifesto sem atualizar BLAKE3, deve falhar fechado em BLAKE3.
        let mut partial_manifest = manifest.clone();
        partial_manifest.sha256_hex = hex::encode(Sha256::digest(&corrupted_bytes));
        std::fs::write(
            &manifest_path,
            serde_json::to_vec(&partial_manifest).expect("serialização do manifesto parcial"),
        )
        .expect("gravação do manifesto parcial");
        let blake3_err = restore_point_in_time_from_backup_file(
            &backup_path,
            &manifest_path,
            target_seq,
            Some(&target_checkpoint),
        )
        .expect_err("divergência isolada de BLAKE3 no manifesto deve falhar fechado");
        assert!(
            matches!(
                blake3_err,
                PitrError::BackupDigestMismatch {
                    algorithm: "BLAKE3",
                    ..
                }
            ),
            "esperado BackupDigestMismatch(BLAKE3), obtido: {blake3_err:?}"
        );
        assert!(blake3_err
            .to_string()
            .contains(ERR_DB_ASI_RECOVERY_DIVERGENCE));

        let _ = std::fs::remove_file(&backup_path);
        let _ = std::fs::remove_file(&manifest_path);
    }

    #[test]
    fn pitr_rejects_unknown_fields_in_nested_checkpoint_and_records() {
        let all_records = records();
        let full_checkpoint = checkpoint();

        let unique_id = format!(
            "arkhe-wormgraph-pitr-unknown-fields-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("relógio do sistema após UNIX_EPOCH")
                .as_nanos()
        );
        let backup_path = std::env::temp_dir().join(format!("{unique_id}.backup.json"));
        let manifest_path = std::env::temp_dir().join(format!("{unique_id}.manifest.json"));

        let base_manifest = write_pitr_backup_with_manifest(
            &backup_path,
            &manifest_path,
            &full_checkpoint,
            &all_records,
        )
        .expect("gravação inicial do backup PITR com manifesto deve suceder");
        let base_bytes =
            std::fs::read(&backup_path).expect("leitura do backup PITR válido em disco");

        let write_mutated_backup_and_manifest =
            |mutated_json: &serde_json::Value| -> Result<SerializedPitrBackup, PitrError> {
                let mutated_bytes = serde_json::to_vec(mutated_json)
                    .expect("serialização do JSON adulterado de backup PITR");
                let (sha256_hex, blake3_hex) = compute_backup_digests(&mutated_bytes);
                let mut updated_manifest = base_manifest.clone();
                updated_manifest.payload_bytes = mutated_bytes.len() as u64;
                updated_manifest.sha256_hex = sha256_hex;
                updated_manifest.blake3_hex = blake3_hex;

                std::fs::write(&backup_path, &mutated_bytes)
                    .expect("gravação do backup PITR adulterado");
                std::fs::write(
                    &manifest_path,
                    serde_json::to_vec(&updated_manifest)
                        .expect("serialização do manifesto PITR atualizado"),
                )
                .expect("gravação do manifesto PITR atualizado");

                load_and_verify_pitr_backup(&backup_path, &manifest_path)
            };

        // 1. Campo desconhecido injetado dentro de `checkpoint` (CheckpointBinding).
        let mut checkpoint_mutated: serde_json::Value =
            serde_json::from_slice(&base_bytes).expect("parse JSON do backup PITR base");
        checkpoint_mutated["checkpoint"]
            .as_object_mut()
            .expect("campo `checkpoint` deve ser um objeto JSON")
            .insert(
                "unexpected_checkpoint_field".to_owned(),
                serde_json::json!("injected"),
            );
        let checkpoint_res = write_mutated_backup_and_manifest(&checkpoint_mutated);

        // 2. Campo desconhecido injetado dentro de `records[0]` (SequencedRecord).
        let mut record_mutated: serde_json::Value =
            serde_json::from_slice(&base_bytes).expect("parse JSON do backup PITR base");
        record_mutated["records"]
            .as_array_mut()
            .expect("campo `records` deve ser um array JSON")[0]
            .as_object_mut()
            .expect("elemento `records[0]` deve ser um objeto JSON")
            .insert(
                "unexpected_record_field".to_owned(),
                serde_json::json!(12345),
            );
        let record_res = write_mutated_backup_and_manifest(&record_mutated);

        let _ = std::fs::remove_file(&backup_path);
        let _ = std::fs::remove_file(&manifest_path);

        assert!(
            matches!(checkpoint_res, Err(PitrError::InvalidFormat(_))),
            "campo desconhecido aninhado em `checkpoint` deve ser rejeitado com InvalidFormat, obtido: {checkpoint_res:?}"
        );
        assert!(
            matches!(record_res, Err(PitrError::InvalidFormat(_))),
            "campo desconhecido aninhado em `records[0]` deve ser rejeitado com InvalidFormat, obtido: {record_res:?}"
        );
    }

    fn pitr_temp_paths(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let unique_id = format!(
            "arkhe-wormgraph-pitr-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("relógio do sistema após UNIX_EPOCH")
                .as_nanos()
        );
        (
            std::env::temp_dir().join(format!("{unique_id}.backup.json")),
            std::env::temp_dir().join(format!("{unique_id}.manifest.json")),
        )
    }

    fn write_raw_pitr_backup_and_valid_manifest(
        backup_path: &Path,
        manifest_path: &Path,
        raw_backup: &[u8],
        cp: &CheckpointBinding,
    ) {
        let (sha256_hex, blake3_hex) = compute_backup_digests(raw_backup);
        let manifest = PitrBackupManifest {
            schema_version: PITR_BACKUP_MANIFEST_SCHEMA_VERSION.to_owned(),
            payload_bytes: raw_backup.len() as u64,
            sha256_hex,
            blake3_hex,
            checkpoint_root_hex: cp.root.to_hex(),
            leaf_count: cp.leaf_count,
        };
        std::fs::write(backup_path, raw_backup).expect("gravação do payload bruto de backup PITR");
        std::fs::write(
            manifest_path,
            serde_json::to_vec(&manifest).expect("serialização do manifesto PITR"),
        )
        .expect("gravação do manifesto PITR");
    }

    #[test]
    fn pitr_load_rejects_unknown_fields_in_checkpoint_and_records() {
        let all_records = records();
        let full_checkpoint = checkpoint();
        let base_envelope = SerializedPitrBackup {
            schema_version: PITR_BACKUP_SCHEMA_VERSION.to_owned(),
            checkpoint: full_checkpoint.clone(),
            records: all_records,
        };

        // 1. Campo desconhecido em `checkpoint` (`CheckpointBinding`).
        let mut checkpoint_extra =
            serde_json::to_value(&base_envelope).expect("serialização de envelope PITR");
        checkpoint_extra["checkpoint"]
            .as_object_mut()
            .expect("checkpoint deve ser objeto JSON")
            .insert(
                "unexpected_checkpoint_field".to_owned(),
                serde_json::json!(true),
            );
        let raw_cp_extra =
            serde_json::to_vec(&checkpoint_extra).expect("serialização do JSON adulterado");
        let (cp_backup_path, cp_manifest_path) = pitr_temp_paths("unknown-checkpoint");
        write_raw_pitr_backup_and_valid_manifest(
            &cp_backup_path,
            &cp_manifest_path,
            &raw_cp_extra,
            &full_checkpoint,
        );
        let cp_res = load_and_verify_pitr_backup(&cp_backup_path, &cp_manifest_path);
        let _ = std::fs::remove_file(&cp_backup_path);
        let _ = std::fs::remove_file(&cp_manifest_path);
        let cp_err = cp_res
            .expect_err("campo desconhecido em CheckpointBinding deve ser rejeitado fail-closed");
        assert!(
            matches!(
                cp_err,
                PitrError::InvalidFormat(ref msg) if msg.contains("unexpected_checkpoint_field")
            ),
            "esperado InvalidFormat acusando campo desconhecido em checkpoint, obtido: {cp_err:?}"
        );

        // 2. Campo desconhecido em `records[*]` (`SequencedRecord`).
        let mut record_extra =
            serde_json::to_value(&base_envelope).expect("serialização de envelope PITR");
        record_extra["records"][0]
            .as_object_mut()
            .expect("records[0] deve ser objeto JSON")
            .insert("unexpected_record_field".to_owned(), serde_json::json!(42));
        let raw_rec_extra =
            serde_json::to_vec(&record_extra).expect("serialização do JSON adulterado");
        let (rec_backup_path, rec_manifest_path) = pitr_temp_paths("unknown-record");
        write_raw_pitr_backup_and_valid_manifest(
            &rec_backup_path,
            &rec_manifest_path,
            &raw_rec_extra,
            &full_checkpoint,
        );
        let rec_res = load_and_verify_pitr_backup(&rec_backup_path, &rec_manifest_path);
        let _ = std::fs::remove_file(&rec_backup_path);
        let _ = std::fs::remove_file(&rec_manifest_path);
        let rec_err = rec_res
            .expect_err("campo desconhecido em SequencedRecord deve ser rejeitado fail-closed");
        assert!(
            matches!(
                rec_err,
                PitrError::InvalidFormat(ref msg) if msg.contains("unexpected_record_field")
            ),
            "esperado InvalidFormat acusando campo desconhecido em records[*], obtido: {rec_err:?}"
        );
    }

    #[test]
    fn pitr_load_rejects_duplicate_json_keys_in_manifest_and_backup_under_f01() {
        let all_records = records();
        let full_checkpoint = checkpoint();
        let (backup_path, manifest_path) = pitr_temp_paths("duplicate-keys");

        write_pitr_backup_with_manifest(
            &backup_path,
            &manifest_path,
            &full_checkpoint,
            &all_records,
        )
        .expect("gravação inicial de backup PITR deve suceder");

        // 1. Chave duplicada no manifesto PITR deve falhar sob parser estrito F0.1.
        let valid_manifest_str =
            std::fs::read_to_string(&manifest_path).expect("leitura do manifesto PITR");
        assert!(valid_manifest_str.contains("\"schema_version\":"));
        let dup_manifest_str = valid_manifest_str.replacen(
            "\"schema_version\":",
            "\"schema_version\":\"dup\",\"schema_version\":",
            1,
        );
        std::fs::write(&manifest_path, dup_manifest_str.as_bytes())
            .expect("gravação do manifesto com chave duplicada");
        let manifest_err = load_and_verify_pitr_backup(&backup_path, &manifest_path)
            .expect_err("chave duplicada no manifesto PITR deve ser rejeitada sob F0.1");
        assert!(
            matches!(
                manifest_err,
                PitrError::InvalidFormat(ref msg)
                    if msg.contains("chave JSON duplicada") && msg.contains("F0.1")
            ),
            "esperado InvalidFormat com rejeição F0.1 para chave duplicada no manifesto, obtido: {manifest_err:?}"
        );

        // 2. Chave duplicada aninhada no payload de backup PITR (em `checkpoint` e em `records[0]`)
        //    com digests de manifesto coerentes deve falhar sob parser estrito F0.1.
        let valid_backup_str =
            std::fs::read_to_string(&backup_path).expect("leitura do backup PITR");
        assert!(valid_backup_str.contains("\"tenant_id\":"));
        let dup_checkpoint_backup =
            valid_backup_str.replacen("\"tenant_id\":", "\"tenant_id\":\"dup\",\"tenant_id\":", 1);
        write_raw_pitr_backup_and_valid_manifest(
            &backup_path,
            &manifest_path,
            dup_checkpoint_backup.as_bytes(),
            &full_checkpoint,
        );
        let backup_cp_err = load_and_verify_pitr_backup(&backup_path, &manifest_path)
            .expect_err("chave duplicada em checkpoint no backup PITR deve ser rejeitada sob F0.1");
        assert!(
            matches!(
                backup_cp_err,
                PitrError::InvalidFormat(ref msg)
                    if msg.contains("chave JSON duplicada") && msg.contains("F0.1")
            ),
            "esperado InvalidFormat com rejeição F0.1 para chave duplicada em checkpoint, obtido: {backup_cp_err:?}"
        );

        assert!(valid_backup_str.contains("\"append_sequence\":"));
        let dup_record_backup = valid_backup_str.replacen(
            "\"append_sequence\":",
            "\"append_sequence\":999,\"append_sequence\":",
            1,
        );
        write_raw_pitr_backup_and_valid_manifest(
            &backup_path,
            &manifest_path,
            dup_record_backup.as_bytes(),
            &full_checkpoint,
        );
        let backup_rec_res = load_and_verify_pitr_backup(&backup_path, &manifest_path);
        let _ = std::fs::remove_file(&backup_path);
        let _ = std::fs::remove_file(&manifest_path);
        let backup_rec_err = backup_rec_res
            .expect_err("chave duplicada em records[*] no backup PITR deve ser rejeitada sob F0.1");
        assert!(
            matches!(
                backup_rec_err,
                PitrError::InvalidFormat(ref msg)
                    if msg.contains("chave JSON duplicada") && msg.contains("F0.1")
            ),
            "esperado InvalidFormat com rejeição F0.1 para chave duplicada em records[*], obtido: {backup_rec_err:?}"
        );
    }
}
