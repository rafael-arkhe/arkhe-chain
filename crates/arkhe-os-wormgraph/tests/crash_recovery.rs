use std::env;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tempfile::tempdir;

#[test]
fn test_crash_recovery_sigkill_ipc() {
    let dir = tempdir().unwrap();
    let dir_path = dir.path().to_str().unwrap().to_string();

    let exe = env::current_exe().unwrap();
    let mut child = Command::new(&exe)
        .arg("crash_recovery_writer_subprocess_routine")
        .arg("--exact")
        .env("ARKHE_TEST_DIR", &dir_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let mut max_seen: u32 = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).expect("read") == 0 {
            break;
        }
        if let Ok(n) = line.trim().parse::<u32>() {
            max_seen = n;
            // Force crash after hitting at least 15 events
            if n >= 15 {
                break;
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();

    assert!(
        max_seen >= 15,
        "Child failed to flush expected minimum target before dying"
    );

    let config_recovery = arkhe_os_wormgraph::wal::WalConfig {
        dir: PathBuf::from(dir_path),
        sync_on_append: true,
        max_entries_per_segment: 10,
    };

    let mut recovered_wal =
        arkhe_os_wormgraph::wal::WriteAheadLog::open(config_recovery).expect("wal open recovery");
    let events = recovered_wal.recover().expect("recovery");

    // INV-STATE-04a: recover at least confirmed
    assert!(
        events.len() as u32 >= max_seen,
        "Recovery yielded fewer items than successfully fsynced!"
    );

    // INV-STATE-04b: prefix contiguous checking
    for (expected, payload) in events.iter().enumerate() {
        let val = u32::from_le_bytes(payload.clone().try_into().unwrap());
        assert_eq!(
            val, expected as u32,
            "INV-STATE-04b Prefix closed invariant failed with gap"
        );
    }
}

#[test]
fn crash_recovery_writer_subprocess_routine() {
    if let Ok(dir_path) = std::env::var("ARKHE_TEST_DIR") {
        let config = arkhe_os_wormgraph::wal::WalConfig {
            dir: PathBuf::from(dir_path),
            sync_on_append: true,
            max_entries_per_segment: 10,
        };
        let mut wal = arkhe_os_wormgraph::wal::WriteAheadLog::open(config).unwrap();

        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        use std::io::Write;

        // Keep pushing values
        for i in 0u32..500 {
            let payload = i.to_le_bytes().to_vec();
            wal.append(&payload).unwrap();
            writeln!(out, "{}", i).unwrap();
            out.flush().unwrap();
        }
        loop {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}
