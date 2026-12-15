use arkhe_core::Digest32;
use arkhe_runtime::portable_wer::{
    InMemoryPortableWerIndex, PgPortableWerIndex, PortableWerIndex, PortableWerIndexEntry,
};
use arkhe_verify_core::mmr::{
    build_append_root_and_proof_from_peaks, verify_inclusion_proof_bytes_checked, Mmr,
};
use arkhe_wormgraph::regenerate::advance_peaks;
use async_trait::async_trait;
use sqlx::PgPool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Wrapper around `InMemoryPortableWerIndex` that counts calls to `list_entries`
/// so regression tests fail if incremental append paths ever regress to full scans.
struct NoScanPortableWerIndex {
    inner: InMemoryPortableWerIndex,
    list_calls: AtomicUsize,
}

impl NoScanPortableWerIndex {
    fn new() -> Self {
        Self {
            inner: InMemoryPortableWerIndex::default(),
            list_calls: AtomicUsize::new(0),
        }
    }

    fn list_calls(&self) -> usize {
        self.list_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PortableWerIndex for NoScanPortableWerIndex {
    async fn insert_entry(&self, entry: &PortableWerIndexEntry) -> Result<(), String> {
        self.inner.insert_entry(entry).await
    }

    async fn list_entries(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Vec<PortableWerIndexEntry>, String> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_entries(tenant_id, stream_id).await
    }

    async fn latest_entry(
        &self,
        tenant_id: &str,
        stream_id: &str,
    ) -> Result<Option<PortableWerIndexEntry>, String> {
        self.inner.latest_entry(tenant_id, stream_id).await
    }

    async fn has_execution_id(
        &self,
        tenant_id: &str,
        stream_id: &str,
        execution_id: &str,
    ) -> Result<bool, String> {
        self.inner
            .has_execution_id(tenant_id, stream_id, execution_id)
            .await
    }
}

#[tokio::test]
async fn portable_wer_index_o1_tail_and_incremental_peaks_never_call_list_entries() {
    let index = NoScanPortableWerIndex::new();
    let tenant = "tenant-no-scan";
    let stream = "stream-no-scan";

    let mut leaves: Vec<Vec<u8>> = Vec::new();
    for leaf_index in 0..32usize {
        let exec_id = format!("exec-{leaf_index}");
        assert!(
            !index
                .has_execution_id(tenant, stream, &exec_id)
                .await
                .unwrap(),
            "fresh execution_id must not exist"
        );

        let tail = index.latest_entry(tenant, stream).await.unwrap();
        let (prev_count, prev_peaks): (usize, Vec<[u8; 32]>) = match tail {
            None => (0, Vec::new()),
            Some(entry) => (
                entry.leaf_index + 1,
                entry
                    .checkpoint_peaks
                    .expect("incremental entries must store checkpoint_peaks"),
            ),
        };
        assert_eq!(prev_count, leaf_index);

        let mut record_hash = [0u8; 32];
        record_hash[24..].copy_from_slice(&(leaf_index as u64 + 1).to_be_bytes());
        leaves.push(record_hash.to_vec());

        // Advance peaks incrementally and build inclusion proof in O(log N).
        let (inc_root, inc_proof) =
            build_append_root_and_proof_from_peaks(prev_count, &prev_peaks, &record_hash).unwrap();
        let mut full_mmr = Mmr::new();
        for leaf in &leaves {
            full_mmr.append(leaf);
        }
        let (full_root, full_proof) = full_mmr.root_and_proof(leaf_index).unwrap();
        assert_eq!(inc_root, full_root, "root mismatch at leaf {leaf_index}");
        assert_eq!(inc_proof, full_proof, "proof mismatch at leaf {leaf_index}");
        verify_inclusion_proof_bytes_checked(&record_hash, &inc_proof, &inc_root).unwrap();

        let prev_peaks_d32: Vec<Digest32> = prev_peaks.iter().copied().map(Digest32).collect();
        let next_mmr =
            advance_peaks(prev_count as u64, &prev_peaks_d32, Digest32(record_hash)).unwrap();
        let next_peaks: Vec<[u8; 32]> = next_mmr.peaks.into_iter().map(|p| p.0).collect();

        let entry = PortableWerIndexEntry {
            tenant_id: tenant.into(),
            stream_id: stream.into(),
            leaf_index,
            execution_id: exec_id.clone(),
            record_hash: Digest32(record_hash),
            worm_object_uri: format!("s3://worm/{tenant}/{stream}/{leaf_index:08}.json"),
            worm_object_sha256: [leaf_index as u8; 32],
            checkpoint_root: inc_root,
            checkpoint_leaf_count: (leaf_index + 1) as u64,
            checkpoint_peaks: Some(next_peaks),
            issued_at: 1_700_000_000 + leaf_index as u64,
            tee_measurement_pcr: None,
            witness_count: 0,
            external_timestamp_secs: Some(1_700_000_000 + leaf_index as u64),
        };
        index.insert_entry(&entry).await.unwrap();

        assert!(index
            .has_execution_id(tenant, stream, &exec_id)
            .await
            .unwrap());
    }

    assert_eq!(
        index.list_calls(),
        0,
        "incremental append loop must never call list_entries"
    );
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL with migrated portable_wer_objects table"]
async fn pg_portable_wer_index_persists_checkpoint_peaks_and_serves_o1_tail() {
    let url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL is required");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tenant = format!("tenant-pwer-idx-{}-{nanos}", std::process::id());
    let other_tenant = format!("tenant-pwer-other-{}-{nanos}", std::process::id());
    let stream = "portable-wer-stream";

    let pool = PgPool::connect(&url).await.unwrap();
    let index = PgPortableWerIndex::new(pool.clone()).await.unwrap();
    assert!(index.latest_entry(&tenant, stream).await.unwrap().is_none());
    assert!(!index
        .has_execution_id(&tenant, stream, "exec-0")
        .await
        .unwrap());

    let mut prev_peaks: Vec<[u8; 32]> = Vec::new();
    for leaf_index in 0..7usize {
        let mut record_hash = [0u8; 32];
        record_hash[24..].copy_from_slice(&(leaf_index as u64 + 10).to_be_bytes());
        let (root, _) =
            build_append_root_and_proof_from_peaks(leaf_index, &prev_peaks, &record_hash).unwrap();
        let prev_d32: Vec<Digest32> = prev_peaks.iter().copied().map(Digest32).collect();
        let mmr = advance_peaks(leaf_index as u64, &prev_d32, Digest32(record_hash)).unwrap();
        let next_peaks: Vec<[u8; 32]> = mmr.peaks.into_iter().map(|p| p.0).collect();

        let entry = PortableWerIndexEntry {
            tenant_id: tenant.clone(),
            stream_id: stream.into(),
            leaf_index,
            execution_id: format!("exec-{leaf_index}"),
            record_hash: Digest32(record_hash),
            worm_object_uri: format!("s3://worm/{tenant}/{stream}/{leaf_index:08}.json"),
            worm_object_sha256: [leaf_index as u8; 32],
            checkpoint_root: root,
            checkpoint_leaf_count: (leaf_index + 1) as u64,
            checkpoint_peaks: Some(next_peaks.clone()),
            issued_at: 1_700_000_000 + leaf_index as u64,
            tee_measurement_pcr: None,
            witness_count: 0,
            external_timestamp_secs: Some(1_700_000_000 + leaf_index as u64),
        };
        index.insert_entry(&entry).await.unwrap();
        prev_peaks = next_peaks;

        let latest = index
            .latest_entry(&tenant, stream)
            .await
            .unwrap()
            .expect("latest entry must exist");
        assert_eq!(latest.leaf_index, leaf_index);
        assert_eq!(
            latest.checkpoint_peaks.as_deref(),
            Some(prev_peaks.as_slice())
        );
        assert!(index
            .has_execution_id(&tenant, stream, &format!("exec-{leaf_index}"))
            .await
            .unwrap());
    }

    // Cross-tenant RLS isolation: other_tenant sees nothing.
    assert!(index
        .latest_entry(&other_tenant, stream)
        .await
        .unwrap()
        .is_none());
    assert!(!index
        .has_execution_id(&other_tenant, stream, "exec-0")
        .await
        .unwrap());
    pool.close().await;
}
