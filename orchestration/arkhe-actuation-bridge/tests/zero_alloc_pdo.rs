//! Verifica zero alocações no heap dentro de `EtherCatMaster::run_pdo_cycle`
//! após entrega de comandos aprovados via `EtherCatMailboxDispatcher` e `NonBlockingBusMailbox`.

use arkhe_actuation_bridge::{EtherCatMailboxDispatcher, NoopPreemptionTrigger};
use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
use arkhe_core::Digest32;
use arkhe_ethercat_bus::{
    EtherCatMaster, InMemoryRedundantRing, JointId, OperationMode, EXPECTED_RING_WKC,
};
use arkhe_kernel::authorized_action_executor::{ActuatorDispatcher, SafeActuatorCommand};
use ed25519_dalek::SigningKey;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn authorize_and_energize(master: &mut EtherCatMaster<InMemoryRedundantRing>) {
    let signer = SigningKey::from_bytes(&[21u8; 32]);
    let pubkey = signer.verifying_key().to_bytes();
    let engine = [4u8; 32];
    let binary = [5u8; 32];
    let image = format!("sha256:{}", "d".repeat(64));

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-broker/ethercat.sock"),
        expected_peer_uid: 10001,
    };

    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();

    let mut qual = BarrierQualification {
        version: 1,
        image: image.clone(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: 1_000,
        expires_at: 10_000,
        evidence_digest: [8u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(&signer);

    let binding = ChannelPolicyBinding {
        policy_digest: [9u8; 32],
        image,
        allowed_channels: vec![Channel::LocalIpc],
        isolation: spec,
    };

    master
        .authorize_with_barrier(
            b"ethercat-zero-alloc-pdo",
            Channel::LocalIpc,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            5_000,
        )
        .unwrap();
    master.request_energize().unwrap();
    for _ in 0..4 {
        master.run_pdo_cycle().unwrap();
    }
    assert!(master.all_drives_operational());
}

#[test]
fn run_pdo_cycle_performs_zero_heap_allocations_after_mailbox_dispatch() {
    let mut master = EtherCatMaster::new(InMemoryRedundantRing::new());
    authorize_and_energize(&mut master);

    let dispatcher = EtherCatMailboxDispatcher::new(
        master.mailbox(),
        OperationMode::CyclicSynchronousTorque,
        NoopPreemptionTrigger,
    );

    for joint in JointId::ALL {
        let cmd = SafeActuatorCommand {
            actuator_id: joint.name().to_string(),
            proposal_hash: Digest32([1u8; 32]),
            nonce: Digest32([joint.index() as u8; 32]),
            context_id: Digest32([2u8; 32]),
            requested_torque_ratio: 0.25,
            applied_torque_ratio: 0.25,
            torque_clamped: false,
            applied_torque_nm: 5.0,
            applied_velocity_rad_s: 0.5,
            applied_position_rad: 0.05,
            velocity_clamped: false,
            position_clamped: false,
            payload: Vec::new(),
        };
        dispatcher.dispatch(&cmd).unwrap();
    }

    ALLOC_COUNT.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
    let report = master.run_pdo_cycle().unwrap();
    TRACKING.store(false, Ordering::SeqCst);
    let allocs = ALLOC_COUNT.load(Ordering::SeqCst);

    assert_eq!(report.reconciled_wkc, EXPECTED_RING_WKC);
    assert_eq!(
        allocs, 0,
        "run_pdo_cycle realizou {allocs} alocações no heap durante o ciclo de 1 kHz"
    );
}
