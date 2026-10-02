use arkhe_os_wormgraph::cid::compute_cid_v1;
use arkhe_os_wormgraph::index::sqlite::{EventIndexRecord, SqliteIndex};

#[test]
fn test_index_consistency_with_cid() {
    let payload = b"wormgraph-event-data";
    let cid = compute_cid_v1(payload);

    let mut index = SqliteIndex::new();
    let record = EventIndexRecord {
        sequence: 1,
        kind: 100,
        timestamp_ns: 1700000000000000000,
        cid: cid.clone(),
        record_hash: vec![1, 2, 3],
        payload_hash: vec![4, 5, 6],
    };

    index.insert(record.clone()).expect("Insert should succeed");

    let queried = index
        .query_by_cid(&cid)
        .expect("Record must be found by CID O(1)");
    assert_eq!(queried.cid, cid);
    assert_eq!(queried.sequence, 1);
}
