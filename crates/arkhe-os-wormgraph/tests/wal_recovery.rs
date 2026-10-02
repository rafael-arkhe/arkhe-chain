use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog};
use tempfile::tempdir;

#[test]
fn test_wal_recovery_truncates_partial_or_corrupt_entry() {
    let dir = tempdir().expect("tempdir creation");
    let config = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
    };

    let mut wal = WriteAheadLog::open(config).expect("wal open");
    wal.append(b"event-0").expect("append 0");
    wal.append(b"event-1").expect("append 1");

    // Simulate crash/partial append by appending corrupt/incomplete data directly to wal.0
    let wal_path = dir.path().join("wal.0");
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .expect("open wal.0");
    use std::io::Write;
    file.write_all(&[10, 0, 0, 0]).expect("partial write len"); // length 10
    file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF])
        .expect("invalid checksum");
    file.write_all(b"partial").expect("partial payload");
    file.sync_all().expect("sync");

    // Re-open and recover
    let config_recovery = WalConfig {
        dir: dir.path().to_path_buf(),
        sync_on_append: true,
        max_entries_per_segment: 10,
    };
    let mut recovered_wal = WriteAheadLog::open(config_recovery).expect("wal open recovery");
    let events = recovered_wal.recover().expect("recovery");

    assert_eq!(events.len(), 2);
    assert_eq!(events[0], b"event-0");
    assert_eq!(events[1], b"event-1");
}
