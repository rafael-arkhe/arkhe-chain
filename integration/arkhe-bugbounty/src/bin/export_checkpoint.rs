//! Export a persisted tenant snapshot and MMR proof for offline anchoring.
use arkhe_core::{canonical::encode_value, Digest32};
use arkhe_verify_core::mmr::{build_append_root_and_proof_from_peaks, profile::PROFILE_DIGEST_HEX};
use arkhe_wormgraph::regenerate::{advance_peaks, DEFAULT_STREAM_ID};
use sqlx::Row;

const MAX_LEGACY_CATCHUP_LEAVES: i64 = 1_000_000;

fn mmr_size(leaf_count: u64) -> u64 {
    leaf_count
        .saturating_mul(2)
        .saturating_sub(leaf_count.count_ones() as u64)
}

fn parse_peaks(raw: &[Vec<u8>]) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error>> {
    raw.iter()
        .map(|p| {
            p.as_slice()
                .try_into()
                .map_err(|_| "invalid peak length".into())
        })
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("DATABASE_URL")?;
    let tenant = std::env::var("ARKHE_TENANT_ID")?;
    let output = std::env::args().nth(1).ok_or("output file required")?;
    let graph = arkhe_wormgraph::postgres::PgWormGraph::connect(&url, &tenant).await?;
    graph.health().await?;
    let pool = arkhe_sql::pool::connect(&url, 2).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await?;
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("arkhe:wormgraph:{tenant}"))
        .execute(&mut *tx)
        .await?;

    let latest_record: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT append_sequence, record_hash
         FROM wormgraph_records
         WHERE tenant_id=$1
         ORDER BY append_sequence DESC
         LIMIT 1",
    )
    .bind(&tenant)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((_latest_seq, latest_leaf)) = latest_record else {
        return Err("no persisted WormGraph evidence to anchor".into());
    };

    // Fast path: read the latest 2 persisted incremental checkpoints for DEFAULT_STREAM_ID.
    let cp_rows = sqlx::query(
        "SELECT leaf_count, peaks, covered_up_to_hash
         FROM mmr_checkpoints
         WHERE tenant_id=$1 AND stream_id=$2
         ORDER BY leaf_count DESC
         LIMIT 2",
    )
    .bind(&tenant)
    .bind(DEFAULT_STREAM_ID)
    .fetch_all(&mut *tx)
    .await?;

    let (n, peaks_bytes, root, proof) = if let Some(top) = cp_rows.first() {
        let top_lc = usize::try_from(top.try_get::<i64, _>("leaf_count")?)?;
        let top_covered: Vec<u8> = top.try_get("covered_up_to_hash")?;
        let top_peaks_raw: Vec<Vec<u8>> = top.try_get("peaks")?;
        let top_peaks = parse_peaks(&top_peaks_raw)?;

        let prev_peaks_opt: Option<Vec<[u8; 32]>> = if top_covered == latest_leaf {
            if top_lc == 1 {
                Some(Vec::new())
            } else if let Some(prev) = cp_rows.get(1) {
                let prev_lc = usize::try_from(prev.try_get::<i64, _>("leaf_count")?)?;
                if prev_lc + 1 == top_lc {
                    let raw: Vec<Vec<u8>> = prev.try_get("peaks")?;
                    Some(parse_peaks(&raw)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(prev_peaks) = prev_peaks_opt {
            let (root, proof) =
                build_append_root_and_proof_from_peaks(top_lc - 1, &prev_peaks, &latest_leaf)?;
            (top_lc, top_peaks_raw, root, proof)
        } else {
            // Bounded legacy fallback: catch up only uncheckpointed rows after top_covered.
            let cp_seq: Option<i64> = sqlx::query_scalar(
                "SELECT append_sequence FROM wormgraph_records WHERE tenant_id=$1 AND record_hash=$2",
            )
            .bind(&tenant)
            .bind(&top_covered)
            .fetch_optional(&mut *tx)
            .await?;

            let tail: Vec<Vec<u8>> = sqlx::query_scalar(
                "SELECT record_hash
                 FROM wormgraph_records
                 WHERE tenant_id=$1 AND ($2::bigint IS NULL OR append_sequence > $2)
                 ORDER BY append_sequence ASC
                 LIMIT $3",
            )
            .bind(&tenant)
            .bind(cp_seq)
            .bind(MAX_LEGACY_CATCHUP_LEAVES + 1)
            .fetch_all(&mut *tx)
            .await?;

            if tail.is_empty() {
                return Err("legacy checkpoint missing predecessor peaks".into());
            }
            if (top_lc as i64) + (tail.len() as i64) > MAX_LEGACY_CATCHUP_LEAVES {
                return Err("legacy catch-up leaf limit exceeded".into());
            }

            let mut cur_lc = if cp_seq.is_some() { top_lc as u64 } else { 0 };
            let mut cur_peaks: Vec<Digest32> = if cp_seq.is_some() {
                top_peaks.into_iter().map(Digest32).collect()
            } else {
                Vec::new()
            };
            let mut prev_peaks_for_last = Vec::new();
            for (idx, raw) in tail.iter().enumerate() {
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid record_hash length")?;
                if idx + 1 == tail.len() {
                    prev_peaks_for_last = cur_peaks.iter().map(|p| p.0).collect();
                }
                let snap = advance_peaks(cur_lc, &cur_peaks, Digest32(arr))
                    .map_err(|e| format!("advance_peaks failed: {e:?}"))?;
                cur_lc = snap.leaf_count;
                cur_peaks = snap.peaks;
            }
            let (root, proof) = build_append_root_and_proof_from_peaks(
                (cur_lc - 1) as usize,
                &prev_peaks_for_last,
                &latest_leaf,
            )?;
            let peaks_vec: Vec<Vec<u8>> = cur_peaks.iter().map(|p| p.0.to_vec()).collect();
            (cur_lc as usize, peaks_vec, root, proof)
        }
    } else {
        // Bounded legacy fallback when no mmr_checkpoints exist yet for this tenant.
        let leaves: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT record_hash
             FROM wormgraph_records
             WHERE tenant_id=$1
             ORDER BY append_sequence ASC
             LIMIT $2",
        )
        .bind(&tenant)
        .bind(MAX_LEGACY_CATCHUP_LEAVES + 1)
        .fetch_all(&mut *tx)
        .await?;
        if leaves.is_empty() {
            return Err("no persisted WormGraph evidence to anchor".into());
        }
        if leaves.len() as i64 > MAX_LEGACY_CATCHUP_LEAVES {
            return Err("legacy catch-up leaf limit exceeded".into());
        }
        let mut cur_lc = 0u64;
        let mut cur_peaks: Vec<Digest32> = Vec::new();
        let mut prev_peaks_for_last = Vec::new();
        for (idx, raw) in leaves.iter().enumerate() {
            let arr: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| "invalid record_hash length")?;
            if idx + 1 == leaves.len() {
                prev_peaks_for_last = cur_peaks.iter().map(|p| p.0).collect();
            }
            let snap = advance_peaks(cur_lc, &cur_peaks, Digest32(arr))
                .map_err(|e| format!("advance_peaks failed: {e:?}"))?;
            cur_lc = snap.leaf_count;
            cur_peaks = snap.peaks;
        }
        let (root, proof) = build_append_root_and_proof_from_peaks(
            (cur_lc - 1) as usize,
            &prev_peaks_for_last,
            &latest_leaf,
        )?;
        let peaks_vec: Vec<Vec<u8>> = cur_peaks.iter().map(|p| p.0.to_vec()).collect();
        (cur_lc as usize, peaks_vec, root, proof)
    };

    let checkpoint = serde_json::json!({"version":1,"tenant_id":tenant,"stream_id":"wormgraph-records-v1","leaf_count":n,"mmr_size":mmr_size(n as u64),"mmr_root":hex::encode(root),"profile_digest":PROFILE_DIGEST_HEX,"covered_up_to_hash":hex::encode(&latest_leaf)});
    let canonical = encode_value(&checkpoint);
    let digest = Digest32::blake3(b"AKG:CHECKPOINT:v1\0", &canonical);
    // The snapshot is retained in the existing append-only checkpoint table.
    sqlx::query("INSERT INTO mmr_checkpoints(tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash) VALUES($1,'wormgraph-records-v1',$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING")
        .bind(&tenant).bind(n as i64).bind(mmr_size(n as u64) as i64).bind(root.to_vec()).bind(peaks_bytes).bind(hex::decode(PROFILE_DIGEST_HEX)?).bind(&latest_leaf).execute(&mut *tx).await?;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT mmr_root FROM mmr_checkpoints WHERE tenant_id=$1 AND stream_id='wormgraph-records-v1' AND leaf_count=$2").bind(&tenant).bind(n as i64).fetch_one(&mut *tx).await?;
    if stored != root {
        return Err("checkpoint conflict".into());
    }
    tx.commit().await?;
    let bundle = serde_json::json!({"checkpoint":checkpoint,"checkpoint_cbor_hex":hex::encode(canonical),"checkpoint_digest":digest.to_hex(),"leaf_hex":hex::encode(&latest_leaf),"proof":proof});
    std::fs::write(output, serde_json::to_vec_pretty(&bundle)?)?;
    println!(
        "Exported persisted checkpoint: {n} leaves, digest {}",
        digest.to_hex()
    );
    Ok(())
}
