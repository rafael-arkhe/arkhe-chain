//! Export a persisted tenant snapshot and MMR proof for offline anchoring.
use arkhe_core::{canonical::encode_value, Digest32};
use arkhe_verify_core::mmr::{
    advance_v1_peaks, bag_peaks_v1, build_append_root_and_proof_from_peaks,
    build_rightmost_proof_from_mountain_leaves,
    profile::{mmr_size, PROFILE_DIGEST_HEX},
};
use sqlx::Row;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("DATABASE_URL")?;
    let tenant = std::env::var("ARKHE_TENANT_ID")?;
    let output = std::env::args().nth(1).ok_or("output file required")?;
    let graph = arkhe_wormgraph::postgres::PgWormGraph::connect(&url, &tenant).await?;
    graph.health().await?;
    let pool = sqlx::PgPool::connect(&url).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await?;
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("arkhe:wormgraph:{tenant}"))
        .execute(&mut *tx)
        .await?;

    let expected_profile = hex::decode(PROFILE_DIGEST_HEX)?;
    let prev_row = sqlx::query(
        "SELECT leaf_count, mmr_size, mmr_root, peaks, profile_digest, covered_up_to_hash \
         FROM mmr_checkpoints \
         WHERE tenant_id=$1 AND stream_id='wormgraph-records-v1' \
         ORDER BY leaf_count DESC \
         LIMIT 1",
    )
    .bind(&tenant)
    .fetch_optional(&mut *tx)
    .await?;

    let (prev_count, prev_peaks, delta_leaves, prev_covered) = if let Some(row) = prev_row {
        let leaf_count_i64: i64 = row.try_get("leaf_count")?;
        let prev_count = usize::try_from(leaf_count_i64)?;
        let stored_mmr_size: i64 = row.try_get("mmr_size")?;
        let stored_profile: Vec<u8> = row.try_get("profile_digest")?;
        let raw_peaks: Vec<Vec<u8>> = row.try_get("peaks")?;
        let covered_hash: Vec<u8> = row.try_get("covered_up_to_hash")?;
        if prev_count == 0
            || stored_mmr_size != mmr_size(prev_count as u64) as i64
            || stored_profile != expected_profile
            || raw_peaks.len() != prev_count.count_ones() as usize
        {
            return Err("persisted checkpoint failed validation".into());
        }
        let peaks: Vec<[u8; 32]> = raw_peaks
            .into_iter()
            .map(|p| {
                p.try_into()
                    .map_err(|_| -> Box<dyn std::error::Error> { "invalid peak length".into() })
            })
            .collect::<Result<_, _>>()?;
        let covered_seq: i64 = sqlx::query_scalar(
            "SELECT append_sequence FROM wormgraph_records \
             WHERE tenant_id=$1 AND record_hash=$2",
        )
        .bind(&tenant)
        .bind(&covered_hash)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or("checkpoint covered record missing from wormgraph_records")?;
        let delta: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT record_hash FROM wormgraph_records \
             WHERE tenant_id=$1 AND append_sequence > $2 \
             ORDER BY append_sequence ASC",
        )
        .bind(&tenant)
        .bind(covered_seq)
        .fetch_all(&mut *tx)
        .await?;
        (prev_count, peaks, delta, Some(covered_hash))
    } else {
        let all_leaves: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT record_hash FROM wormgraph_records \
             WHERE tenant_id=$1 \
             ORDER BY append_sequence ASC",
        )
        .bind(&tenant)
        .fetch_all(&mut *tx)
        .await?;
        (0, Vec::new(), all_leaves, None)
    };

    let n = prev_count + delta_leaves.len();
    if n == 0 {
        return Err("no persisted WormGraph evidence to anchor".into());
    }

    let (peaks, root, proof, last_leaf) =
        if let Some((last, prefix_delta)) = delta_leaves.split_last() {
            let pre_last_peaks = advance_v1_peaks(prev_count, &prev_peaks, prefix_delta)?;
            let pre_last_count = prev_count + prefix_delta.len();
            let (root, proof) =
                build_append_root_and_proof_from_peaks(pre_last_count, &pre_last_peaks, last)?;
            let new_peaks =
                advance_v1_peaks(pre_last_count, &pre_last_peaks, std::slice::from_ref(last))?;
            (new_peaks, root, proof, last.clone())
        } else {
            // No new leaves since the latest checkpoint: build the rightmost proof from only
            // the rightmost mountain's leaves (width = 2^tz(n)) in O(width) instead of O(N).
            let width = 1usize << n.trailing_zeros();
            let mut tail: Vec<Vec<u8>> = sqlx::query_scalar(
                "SELECT record_hash FROM wormgraph_records \
             WHERE tenant_id=$1 \
             ORDER BY append_sequence DESC \
             LIMIT $2",
            )
            .bind(&tenant)
            .bind(width as i64)
            .fetch_all(&mut *tx)
            .await?;
            tail.reverse();
            let (root, proof) = build_rightmost_proof_from_mountain_leaves(n, &prev_peaks, &tail)?;
            let expected_root = bag_peaks_v1(n, &prev_peaks)?;
            if root != expected_root {
                return Err("checkpoint root mismatch".into());
            }
            let covered = prev_covered.ok_or("missing covered_up_to_hash")?;
            (prev_peaks, root, proof, covered)
        };

    let peak_bytes: Vec<Vec<u8>> = peaks.iter().map(|p| p.to_vec()).collect();
    let checkpoint = serde_json::json!({
        "version": 1,
        "tenant_id": tenant,
        "stream_id": "wormgraph-records-v1",
        "leaf_count": n,
        "mmr_size": mmr_size(n as u64),
        "mmr_root": hex::encode(root),
        "profile_digest": PROFILE_DIGEST_HEX,
        "covered_up_to_hash": hex::encode(&last_leaf)
    });
    let canonical = encode_value(&checkpoint);
    let digest = Digest32::blake3(b"AKG:CHECKPOINT:v1\0", &canonical);
    // The snapshot is retained in the existing append-only checkpoint table.
    sqlx::query("INSERT INTO mmr_checkpoints(tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash) VALUES($1,'wormgraph-records-v1',$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING")
        .bind(&tenant)
        .bind(n as i64)
        .bind(mmr_size(n as u64) as i64)
        .bind(root.to_vec())
        .bind(peak_bytes)
        .bind(expected_profile)
        .bind(&last_leaf)
        .execute(&mut *tx)
        .await?;
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT mmr_root FROM mmr_checkpoints WHERE tenant_id=$1 AND stream_id='wormgraph-records-v1' AND leaf_count=$2",
    )
    .bind(&tenant)
    .bind(n as i64)
    .fetch_one(&mut *tx)
    .await?;
    if stored != root {
        return Err("checkpoint conflict".into());
    }
    tx.commit().await?;
    let bundle = serde_json::json!({
        "checkpoint": checkpoint,
        "checkpoint_cbor_hex": hex::encode(canonical),
        "checkpoint_digest": digest.to_hex(),
        "leaf_hex": hex::encode(&last_leaf),
        "proof": proof
    });
    std::fs::write(output, serde_json::to_vec_pretty(&bundle)?)?;
    println!(
        "Exported persisted checkpoint: {n} leaves, digest {}",
        digest.to_hex()
    );
    Ok(())
}
