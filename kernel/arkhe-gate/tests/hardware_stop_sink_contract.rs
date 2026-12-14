use arkhe_gate::{FileHardwareStopSink, HardwareStopSink, InMemoryHardwareStopSink, WatchdogStage};
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after UNIX_EPOCH")
            .as_nanos();
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("{prefix}_{}_{nanos}_{seq}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp contract test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Parameterized contract test suite for any [`HardwareStopSink`] implementation.
///
/// Verifies:
/// - `Debug` bound produces a non-empty representation.
/// - Initial state is inactive (`is_estop_active() == false`).
/// - `trigger_estop(stage, reason)` succeeds (`Ok(())`) and latches active state (`is_estop_active() == true`).
/// - Subsequent escalated triggers succeed and preserve the latched active state.
fn assert_hardware_stop_sink_contract<S: HardwareStopSink + Debug>(sink: &S) {
    assert!(
        !format!("{sink:?}").is_empty(),
        "HardwareStopSink implementation must provide non-empty Debug output"
    );

    assert!(
        !sink.is_estop_active(),
        "fresh HardwareStopSink must start inactive"
    );

    sink.trigger_estop(WatchdogStage::ActiveStop, "contract_watchdog_timeout")
        .expect("initial trigger_estop must return Ok(())");
    assert!(
        sink.is_estop_active(),
        "HardwareStopSink must report active after trigger_estop"
    );

    sink.trigger_estop(WatchdogStage::DeEnergized, "contract_escalated_estop")
        .expect("subsequent escalated trigger_estop must return Ok(())");
    assert!(
        sink.is_estop_active(),
        "HardwareStopSink must remain latched active after repeated triggers"
    );
}

#[test]
fn contract_in_memory() {
    let sink = InMemoryHardwareStopSink::new();
    assert_eq!(sink.trigger_count(), 0);

    assert_hardware_stop_sink_contract(&sink);

    assert_eq!(
        sink.trigger_count(),
        2,
        "InMemoryHardwareStopSink must count both contract triggers"
    );
}

#[test]
fn contract_file() {
    let dir = TempTestDir::new("arkhe_gate_sink_contract_file");
    let estop_path = dir.path().join("estop.signal");

    let sink = FileHardwareStopSink::new(estop_path.clone());
    assert_eq!(sink.path(), estop_path.as_path());

    assert_hardware_stop_sink_contract(&sink);

    let on_disk = fs::read_to_string(&estop_path).expect("E-stop signal file must exist on disk");
    assert_eq!(
        on_disk, "ESTOP stage=DE_ENERGIZED reason=contract_escalated_estop\n",
        "FileHardwareStopSink must persist the latest structured E-stop line on disk"
    );
}

#[test]
fn contract_file_gpio_active_high_and_low() {
    let dir = TempTestDir::new("arkhe_gate_sink_contract_gpio");

    let high_path = dir.path().join("gpio_active_high");
    let high_sink = FileHardwareStopSink::gpio(high_path.clone(), true);
    assert_hardware_stop_sink_contract(&high_sink);
    assert_eq!(
        fs::read_to_string(&high_path).expect("active-high GPIO file must exist"),
        "1"
    );

    let low_path = dir.path().join("gpio_active_low");
    let low_sink = FileHardwareStopSink::gpio(low_path.clone(), false);
    assert_hardware_stop_sink_contract(&low_sink);
    assert_eq!(
        fs::read_to_string(&low_path).expect("active-low GPIO file must exist"),
        "0"
    );
}

#[test]
fn contract_file_error_handling_fails_closed() {
    let dir = TempTestDir::new("arkhe_gate_sink_contract_err");
    let missing_parent_path = dir.path().join("nonexistent_subdir").join("estop.signal");

    let sink = FileHardwareStopSink::new(missing_parent_path);
    assert!(!sink.is_estop_active());

    let err = sink
        .trigger_estop(WatchdogStage::DeEnergized, "unwritable_destination")
        .expect_err("trigger_estop against missing parent directory must return Err");
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

    assert!(
        sink.is_estop_active(),
        "FileHardwareStopSink must latch active (fail-closed) even when disk I/O fails"
    );
}
