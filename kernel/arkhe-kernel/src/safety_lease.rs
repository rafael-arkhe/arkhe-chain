//! Re-exportação canônica do contrato `SafetyEpochLease` v2 (`arkhe-safety-lease-core`).
//!
//! Todos os runtimes (`arkhe-lease-distributor`, `arkhe-safety-daemon`,
//! `arkhe-jules-safety-sidecar` e `arkhe/lib/safety_epoch_lease.py`) compartilham
//! exatamente a mesma codificação binária v2 (`ARKHE:SAFETY:EPOCH_LEASE:v2\0`),
//! derivação SHA-256 `derive_evm_proof_hash` e verificador fail-closed.

pub use arkhe_safety_lease_core::{
    derive_evm_proof_hash, encode_canonical_signing_bytes_v2, LeaseSignature, SafetyEpochLease,
    SafetyEpochLeaseVerifier, SafetyLeaseError, SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_SAFETY_LEASE_BUS_PATH, EVM_HEARTBEAT_PROOF_DOMAIN, GOLDEN_VECTORS_V2_JSON,
    SAFETY_EPOCH_LEASE_DOMAIN, SAFETY_EPOCH_LEASE_VERSION, SAFETY_LEASE_BUS_PATH_ENV,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use serde::Deserialize;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn reexport_enforces_canonical_v2_golden_vectors_and_rejects_v1() {
        #[derive(Deserialize)]
        struct VectorEntry {
            now_unix_secs: u64,
            expected_evm_proof_hash: String,
            canonical_signing_bytes_hex: String,
            lease: SafetyEpochLease,
        }

        #[derive(Deserialize)]
        struct GoldenVectors {
            signer_key_id: String,
            signer_verifying_key_hex: String,
            nominal_none: VectorEntry,
            revoked_some: VectorEntry,
            legacy_v1: VectorEntry,
        }

        assert_eq!(SAFETY_EPOCH_LEASE_VERSION, 2);
        assert_eq!(SAFETY_EPOCH_LEASE_DOMAIN, b"ARKHE:SAFETY:EPOCH_LEASE:v2\0");

        let vectors: GoldenVectors =
            serde_json::from_str(GOLDEN_VECTORS_V2_JSON).expect("parse golden v2 vectors");
        let vk_bytes: [u8; 32] = hex::decode(&vectors.signer_verifying_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let vk = VerifyingKey::from_bytes(&vk_bytes).unwrap();
        let verifier = SafetyEpochLeaseVerifier::with_single_key(&vectors.signer_key_id, vk);
        let mono = Instant::now();

        let nominal = &vectors.nominal_none;
        assert_eq!(
            hex::encode(derive_evm_proof_hash(
                nominal.lease.juno_block_height,
                nominal.lease.juno_block_time_secs,
                &nominal.lease.juno_block_hash,
            )),
            nominal.expected_evm_proof_hash
        );
        assert_eq!(
            hex::encode(nominal.lease.canonical_signing_bytes()),
            nominal.canonical_signing_bytes_hex
        );
        verifier
            .verify_lease_at(&nominal.lease, nominal.now_unix_secs, mono)
            .expect("golden nominal v2 lease must verify");

        let revoked = &vectors.revoked_some;
        assert_eq!(
            hex::encode(revoked.lease.canonical_signing_bytes()),
            revoked.canonical_signing_bytes_hex
        );
        let mut stripped = revoked.lease.clone();
        stripped.local_estop_revoked = false;
        stripped.revocation_reason = None;
        assert!(matches!(
            verifier.verify_lease_at(&stripped, revoked.now_unix_secs, mono),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));

        let legacy = &vectors.legacy_v1;
        assert_eq!(
            verifier.verify_lease_at(&legacy.lease, legacy.now_unix_secs, mono),
            Err(SafetyLeaseError::UnsupportedVersion(1))
        );
    }

    #[test]
    fn shared_memory_bus_local_estop_invalidation_blocks_immediately() {
        let k1 = SigningKey::from_bytes(&[0x55u8; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-lease-bus-v2-test-{}-{nanos}.json",
            std::process::id()
        ));
        let bus = SharedMemoryLeaseBus::new(&path);
        let verifier = SafetyEpochLeaseVerifier::with_single_key("signer-v1", k1.verifying_key())
            .with_bus(bus.clone());

        let proof = derive_evm_proof_hash(1000, now, "abc123blockhash");
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 1,
            juno_block_height: 1000,
            juno_block_time_secs: now,
            juno_block_hash: "abc123blockhash".into(),
            evm_proof_hash: hex::encode(proof),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: now,
            ttl_secs: 30,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        lease.sign_with("signer-v1", &k1);
        bus.write_lease(&lease).unwrap();
        verifier.verify_from_bus().expect("nominal lease must pass");

        bus.invalidate_local("local_hardware_estop").unwrap();
        assert!(matches!(
            verifier.verify_from_bus(),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));

        let mut signed_revoked = lease.clone();
        signed_revoked.local_estop_revoked = true;
        signed_revoked.global_estop = true;
        signed_revoked.revocation_reason = Some("local_hardware_estop".into());
        signed_revoked.signatures.clear();
        signed_revoked.sign_with("signer-v1", &k1);
        bus.write_lease(&signed_revoked).unwrap();
        assert!(matches!(
            verifier.verify_from_bus(),
            Err(SafetyLeaseError::LocalEStopRevoked(msg)) if msg == "local_hardware_estop"
        ));

        let _ = std::fs::remove_file(&path);
    }
}
