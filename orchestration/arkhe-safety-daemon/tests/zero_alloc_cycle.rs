//! Prova determinística de zero alocações no heap durante o ciclo nominal de 1 kHz do
//! `EtherCatSafetyLoop::step_cycle()` (drenagem SHM + clamp pré-token + Ed25519 + PDO 33-DOF).

use arkhe_ethercat_bus::{EtherCatMaster, InMemoryRedundantRing};
use arkhe_safety_daemon::{
    ethercat_loop::{
        authorize_and_energize_in_memory_master, EtherCatSafetyLoop, EtherCatSafetyMetrics,
    },
    watchdog::{MockMonotonicClock, WatchdogThresholds},
};
use arkhe_safety_shm::{ActuatorCommandEnvelope, ShmRingConsumer, ShmRingProducer};
use ed25519_dalek::SigningKey;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

struct CountingAlloc;

static COUNTING_ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING_ENABLED.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

#[test]
fn ethercat_1khz_nominal_cycle_performs_zero_heap_allocations() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe-zero-alloc-cycle-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let shm_path = dir.join("actuator.shm");

    let consumer = ShmRingConsumer::create(&shm_path, 256).expect("create SHM ring");
    let producer = ShmRingProducer::open(&shm_path).expect("open SHM producer");

    let signing_key = SigningKey::from_bytes(&[0x5A; 32]);
    let verifying_key = signing_key.verifying_key();

    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize_in_memory_master(&mut master).expect("energize master");

    let clock = Arc::new(MockMonotonicClock::new(1_000_000));
    let metrics = Arc::new(EtherCatSafetyMetrics::new(0));
    let mut safety_loop = EtherCatSafetyLoop::new(
        master,
        consumer,
        Some(verifying_key),
        WatchdogThresholds::default(),
        clock.clone(),
        metrics.clone(),
    );

    // Pré-aquece um ciclo fora da janela de medição.
    safety_loop.step_cycle(None, 1_000_000);

    // Pré-constrói 100 envelopes válidos assinados por Ed25519 (fora da seção medida).
    let mut envelopes = Vec::with_capacity(100);
    for i in 0..100u32 {
        let mut nonce = [0u8; 32];
        nonce[..4].copy_from_slice(&i.to_le_bytes());
        let mut env = ActuatorCommandEnvelope::new_unsigned(
            (i % 33) as u8,
            8,
            12.5,
            0.5,
            0.05,
            [0x11; 32],
            [0x22; 32],
            nonce,
            [0x33; 32],
            10_000_000_000,
        );
        env.sign(&signing_key);
        envelopes.push(env);
    }

    ALLOC_COUNT.store(0, Ordering::SeqCst);
    COUNTING_ENABLED.store(true, Ordering::SeqCst);

    for (idx, env) in envelopes.iter().enumerate() {
        producer.try_push(env).expect("push envelope");
        clock.advance_ns(1_000_000); // 1 ms (1 kHz)
        safety_loop.record_heartbeat((idx + 1) as u64).unwrap();
        safety_loop.step_cycle(None, 2_000_000);
    }

    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    let allocations = ALLOC_COUNT.load(Ordering::SeqCst);

    let snap = metrics.snapshot();
    assert_eq!(snap.envelopes_approved, 100);
    assert_eq!(snap.envelopes_rejected, 0);
    assert!(snap.all_drives_operational);
    assert_eq!(
        allocations, 0,
        "ciclo nominal EtherCAT 1 kHz realizou {allocations} alocações no heap (esperado: 0)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
