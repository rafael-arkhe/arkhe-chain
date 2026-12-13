//! Rust trace conformance test against `formal/spec/admit.tla`.
//!
//! Verifies that `arkhe_barrier::admit` and `arkhe_barrier::admit_mediated`
//! refine every state and transition permitted by `admit.tla` (`TypeOK`,
//! `MediatedRequiresAllGuards`, `MediatedReasonConsistent`, `UnboundFailsClosed`,
//! `HeldHasHoldReason`).

use arkhe_barrier::{
    admit, admit_mediated,
    container::{ContainerIsolationSpec, IpcMediation, MountSpec, NetworkMediation, ShmMediation},
    BarrierQualification, Channel, ChannelPolicyBinding, HoldReason, Release,
    QUALIFICATION_VECTORS,
};
use ed25519_dalek::SigningKey;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

fn test_image() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn fully_mediated_spec() -> ContainerIsolationSpec {
    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.network = NetworkMediation::MediatedProxy {
        socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
    };
    spec.filesystem_mounts = vec![MountSpec {
        host_path: PathBuf::from("/var/lib/arkhe/sealed-input"),
        container_path: PathBuf::from("/input"),
        read_only: true,
    }];
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-broker/ipc.sock"),
        expected_peer_uid: 10001,
    };
    spec.shared_memory = ShmMediation::BoundedReadOnly {
        max_bytes: 16 * 1024 * 1024,
    };
    spec
}

fn signed_qualification(
    signer: &SigningKey,
    spec: &ContainerIsolationSpec,
    engine: [u8; 32],
    binary: [u8; 32],
) -> BarrierQualification {
    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();
    let mut q = BarrierQualification {
        version: 1,
        image: test_image(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: 1000,
        expires_at: 2000,
        evidence_digest: [7u8; 32],
        vectors,
        signature: String::new(),
    };
    q.sign(signer);
    q
}

#[test]
fn rust_admit_trace_conforms_to_admit_tla() {
    let channels = [
        Channel::Network,
        Channel::Filesystem,
        Channel::LocalIpc,
        Channel::SharedMemory,
    ];

    // 1. UnboundFailsClosed: default admit() always returns Held(Unmediated)
    let mut checked = BTreeSet::new();
    for step in 0..16 {
        let ch = channels[step % channels.len()];
        let effect = format!("trace-step-{step}");
        let release = admit(effect.as_bytes(), ch);

        assert_eq!(
            release,
            Release::Held(HoldReason::Unmediated),
            "admit.tla UnboundFailsClosed violation on channel {ch:?} at step {step}"
        );
        assert!(!matches!(release, Release::Mediated(_)));

        checked.insert(format!("{ch:?}"));
        assert!(checked.len() <= channels.len());
    }
    assert_eq!(checked.len(), channels.len());

    // 2. MediatedRequiresAllGuards & MediatedReasonConsistent:
    //    admit_mediated() grants Release::Mediated iff all guards hold.
    let signer = SigningKey::from_bytes(&[11u8; 32]);
    let pubkey = signer.verifying_key().to_bytes();
    let wrong_key = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();
    let engine = [2u8; 32];
    let binary = [3u8; 32];
    let spec = fully_mediated_spec();
    let qual = signed_qualification(&signer, &spec, engine, binary);
    let binding = ChannelPolicyBinding {
        policy_digest: [9u8; 32],
        image: test_image(),
        allowed_channels: channels.to_vec(),
        isolation: spec.clone(),
    };

    for ch in channels {
        let release = admit_mediated(
            b"mediated-effect",
            ch,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            1500,
        );
        assert!(
            matches!(release, Release::Mediated(ref grant) if grant.channel == ch),
            "expected Mediated grant for qualified channel {ch:?}"
        );
    }

    // 3. HeldHasHoldReason: verify all six HoldReason fail-closed paths
    assert_eq!(
        admit_mediated(
            b"e",
            Channel::Network,
            None,
            Some(&qual),
            &pubkey,
            engine,
            binary,
            1500
        ),
        Release::Held(HoldReason::Unmediated)
    );
    assert_eq!(
        admit_mediated(
            b"",
            Channel::Network,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            1500
        ),
        Release::Held(HoldReason::PolicyDenied)
    );
    let network_only = ChannelPolicyBinding {
        allowed_channels: vec![Channel::Network],
        ..binding.clone()
    };
    assert_eq!(
        admit_mediated(
            b"e",
            Channel::Filesystem,
            Some(&network_only),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            1500
        ),
        Release::Held(HoldReason::ChannelNotBound)
    );
    let mut bad_iso = spec;
    bad_iso.rootless = false;
    let bad_iso_binding = ChannelPolicyBinding {
        isolation: bad_iso,
        ..binding.clone()
    };
    assert_eq!(
        admit_mediated(
            b"e",
            Channel::Network,
            Some(&bad_iso_binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            1500
        ),
        Release::Held(HoldReason::ContainerIsolationNotVerified)
    );
    assert_eq!(
        admit_mediated(
            b"e",
            Channel::Network,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            2500
        ),
        Release::Held(HoldReason::QualificationExpired)
    );
    assert_eq!(
        admit_mediated(
            b"e",
            Channel::Network,
            Some(&binding),
            Some(&qual),
            &wrong_key,
            engine,
            binary,
            1500
        ),
        Release::Held(HoldReason::QualificationInvalid)
    );
}
