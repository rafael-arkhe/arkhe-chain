use super::{checkpoint_from_row, digest_from_bytes, digest_slices, PgWormGraph};
use crate::{
    anchor::SignedCheckpoint,
    replica::{ReplicaBundle, ReplicaObject, ReplicaRecord},
};
use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use sqlx::{Postgres, Row, Transaction};
use std::collections::{HashMap, HashSet};

const REPLICA_CONTENT_BATCH_SIZE: usize = 10_000;

struct ParsedJournalRow {
    append_sequence: u64,
    writer_epoch: u64,
    envelope: EvidenceEnvelope,
}

fn collect_unique(seen: &mut HashSet<Digest32>, list: &mut Vec<Digest32>, digest: Digest32) {
    if seen.insert(digest) {
        list.push(digest);
    }
}

async fn load_memo_packages_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant: &str,
    stream_id: &str,
    hashes: &[Digest32],
) -> Result<HashMap<Digest32, Vec<u8>>, String> {
    if hashes.is_empty() {
        return Ok(HashMap::new());
    }
    let mut out = HashMap::with_capacity(hashes.len());
    for chunk in hashes.chunks(REPLICA_CONTENT_BATCH_SIZE) {
        let slices = digest_slices(chunk);
        let rows = sqlx::query(
            "SELECT record_hash, package_bytes \
             FROM memo_observation_packages \
             WHERE tenant_id = $1 \
               AND stream_id = $2 \
               AND record_hash = ANY($3)",
        )
        .bind(tenant)
        .bind(stream_id)
        .bind(&slices)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
        for row in rows {
            let hash_bytes: Vec<u8> = row.try_get("record_hash").map_err(|e| e.to_string())?;
            let package_bytes: Vec<u8> = row.try_get("package_bytes").map_err(|e| e.to_string())?;
            let digest = digest_from_bytes(&hash_bytes, "record_hash")?;
            out.insert(digest, package_bytes);
        }
    }
    Ok(out)
}

async fn load_work_objects_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant: &str,
    object_type: &str,
    digests: &[Digest32],
) -> Result<HashMap<Digest32, Vec<u8>>, String> {
    if digests.is_empty() {
        return Ok(HashMap::new());
    }
    let mut out = HashMap::with_capacity(digests.len());
    for chunk in digests.chunks(REPLICA_CONTENT_BATCH_SIZE) {
        let slices = digest_slices(chunk);
        let rows = sqlx::query(
            "SELECT object_digest, canonical_bytes \
             FROM work_objects \
             WHERE tenant_id = $1 \
               AND object_type = $2 \
               AND object_digest = ANY($3)",
        )
        .bind(tenant)
        .bind(object_type)
        .bind(&slices)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| e.to_string())?;
        for row in rows {
            let digest_bytes: Vec<u8> = row.try_get("object_digest").map_err(|e| e.to_string())?;
            let canonical_bytes: Vec<u8> =
                row.try_get("canonical_bytes").map_err(|e| e.to_string())?;
            let digest = digest_from_bytes(&digest_bytes, "object_digest")?;
            out.insert(digest, canonical_bytes);
        }
    }
    Ok(out)
}

impl PgWormGraph {
    /// One repeatable-read snapshot of checkpoint, journal, envelopes and contents.
    /// Caller signs the returned bundle; an empty signature is not ready.
    pub async fn export_replica_snapshot(
        &self,
        checkpoint: SignedCheckpoint,
    ) -> Result<ReplicaBundle, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        arkhe_sql::tenant::set_tenant(&mut tx, &self.tenant)
            .await
            .map_err(|e| e.to_string())?;
        let epoch: i64 = sqlx::query_scalar("SELECT arkhe_writer_epoch($1)")
            .bind(&self.tenant)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        if checkpoint.tenant_id != self.tenant
            || checkpoint.stream_id != self.stream_id
            || checkpoint.leaf_count == 0
            || checkpoint.leaf_count > 1_000_000
        {
            return Err("export checkpoint scope or size mismatch".into());
        }
        let row = sqlx::query("SELECT leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash FROM mmr_checkpoints WHERE tenant_id=$1 AND stream_id=$2 AND leaf_count=$3")
            .bind(&self.tenant).bind(&self.stream_id).bind(checkpoint.leaf_count as i64)
            .fetch_one(&mut *tx).await.map_err(|e|e.to_string())?;
        if checkpoint_from_row(&row, &self.tenant, &self.stream_id)? != checkpoint.binding() {
            return Err("signed checkpoint differs from transactional checkpoint".into());
        }
        let rows = sqlx::query("SELECT append_sequence,record_hash,envelope,writer_epoch FROM wormgraph_records WHERE tenant_id=$1 ORDER BY append_sequence LIMIT $2")
            .bind(&self.tenant).bind(checkpoint.leaf_count as i64).fetch_all(&mut *tx).await.map_err(|e|e.to_string())?;

        let mut parsed_rows = Vec::with_capacity(rows.len());
        let mut memo_hashes = Vec::new();
        let mut memo_seen = HashSet::new();
        let mut worker_digests = Vec::new();
        let mut worker_seen = HashSet::new();
        let mut intent_digests = Vec::new();
        let mut intent_seen = HashSet::new();

        for row in rows {
            let envelope: EvidenceEnvelope =
                serde_json::from_value(row.try_get("envelope").map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let stored_hash: Vec<u8> = row.try_get("record_hash").map_err(|e| e.to_string())?;
            if stored_hash != envelope.record_hash.0 {
                return Err("journal/envelope hash mismatch".into());
            }
            let sequence: i64 = row.try_get("append_sequence").map_err(|e| e.to_string())?;
            let append_sequence: u64 =
                sequence.try_into().map_err(|_| "invalid append sequence")?;
            let writer_epoch: u64 = row
                .try_get::<Option<i64>, _>("writer_epoch")
                .map_err(|e| e.to_string())?
                .ok_or("legacy record without verified writer epoch")?
                .try_into()
                .map_err(|_| "invalid record epoch")?;

            if envelope.kind == "MemoObservationPackage/v1" {
                collect_unique(&mut memo_seen, &mut memo_hashes, envelope.record_hash);
            } else {
                collect_unique(
                    &mut worker_seen,
                    &mut worker_digests,
                    envelope.payload_digest,
                );
                if envelope.kind == "work-authorization" {
                    collect_unique(&mut intent_seen, &mut intent_digests, envelope.subject);
                }
            }

            parsed_rows.push(ParsedJournalRow {
                append_sequence,
                writer_epoch,
                envelope,
            });
        }

        let memo_packages =
            load_memo_packages_in_tx(&mut tx, &self.tenant, &self.stream_id, &memo_hashes).await?;
        let worker_objects = load_work_objects_in_tx(
            &mut tx,
            &self.tenant,
            "WorkerExecutionRecord",
            &worker_digests,
        )
        .await?;
        let intent_objects =
            load_work_objects_in_tx(&mut tx, &self.tenant, "WorkIntent", &intent_digests).await?;

        tx.commit().await.map_err(|e| e.to_string())?;

        let mut records = Vec::with_capacity(parsed_rows.len());
        for parsed in parsed_rows {
            let mut contents = Vec::new();
            if parsed.envelope.kind == "MemoObservationPackage/v1" {
                let bytes = memo_packages
                    .get(&parsed.envelope.record_hash)
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "missing memo_observation_packages payload for record {}",
                            parsed.envelope.record_hash
                        )
                    })?;
                contents.push(ReplicaObject {
                    kind: parsed.envelope.kind.clone(),
                    digest: parsed.envelope.payload_digest,
                    bytes,
                });
            } else {
                let worker_bytes = worker_objects
                    .get(&parsed.envelope.payload_digest)
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "missing work_objects WorkerExecutionRecord payload for digest {}",
                            parsed.envelope.payload_digest
                        )
                    })?;
                contents.push(ReplicaObject {
                    kind: "WorkerExecutionRecord".into(),
                    digest: parsed.envelope.payload_digest,
                    bytes: worker_bytes,
                });
                if parsed.envelope.kind == "work-authorization" {
                    let intent_bytes = intent_objects
                        .get(&parsed.envelope.subject)
                        .cloned()
                        .ok_or_else(|| {
                            format!(
                                "missing work_objects WorkIntent payload for digest {}",
                                parsed.envelope.subject
                            )
                        })?;
                    contents.push(ReplicaObject {
                        kind: "WorkIntent".into(),
                        digest: parsed.envelope.subject,
                        bytes: intent_bytes,
                    });
                }
            }
            records.push(ReplicaRecord {
                append_sequence: parsed.append_sequence,
                envelope: parsed.envelope,
                contents,
                writer_epoch: parsed.writer_epoch,
            });
        }

        let bundle = ReplicaBundle {
            schema: "arkhe-replica-bundle-v1".into(),
            writer_epoch: epoch.try_into().map_err(|_| "invalid epoch")?,
            checkpoint,
            records,
            signature_hex: String::new(),
        };
        bundle.verify_contents()?;
        Ok(bundle)
    }
}
