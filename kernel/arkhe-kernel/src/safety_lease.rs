//! Signed distributed `SafetyEpochLease` specification, O(1) fast-read shared-memory bus,
//! and fail-closed verifier anchoring global E-stop state to `xclock-heartbeat-supervisor`
//! and `SafetyPlane.sol`.
//!
//! All runtimes (`arkhe-safety-daemon`, `SafetyPlaneSidecar`, `kernel_isolation_engine.py`)
//! validate the exact same canonical binary signing payload (`SAFETY_EPOCH_LEASE_DOMAIN`).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

/// Canonical domain separator for `SafetyEpochLease` Ed25519 signatures.
pub const SAFETY_EPOCH_LEASE_DOMAIN: &[u8] = b"ARKHE:SAFETY:EPOCH_LEASE:v1\0";

/// Domain separator for deterministic 32-byte `SafetyPlane.sol` `recordHeartbeat` proof hashes.
pub const EVM_HEARTBEAT_PROOF_DOMAIN: &[u8] = b"ARKHE:SAFETY:EVM_HEARTBEAT_PROOF:v1\0";

/// Current wire schema version for [`SafetyEpochLease`].
pub const SAFETY_EPOCH_LEASE_VERSION: u32 = 1;

/// Default bounded clock-drift tolerance (in seconds) between on-chain blocks and local hosts.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 5;

/// Default shared-memory bus path on Unix hosts.
pub const DEFAULT_SAFETY_LEASE_BUS_PATH: &str = "/dev/shm/arkhe-safety-epoch-lease.json";

/// Environment variable configuring the fast-read shared-memory lease bus path.
pub const SAFETY_LEASE_BUS_PATH_ENV: &str = "ARKHE_SAFETY_LEASE_PATH";

/// Errors returned by [`SafetyEpochLeaseVerifier`] (always fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafetyLeaseError {
    #[error("safety epoch lease unavailable or unreadable: {0}")]
    Unavailable(String),
    #[error("safety epoch lease payload corrupted: {0}")]
    Corrupted(String),
    #[error("unsupported safety epoch lease version: {0}")]
    UnsupportedVersion(u32),
    #[error("local host E-stop revoked safety epoch lease: {0}")]
    LocalEStopRevoked(String),
    #[error("global E-stop active in safety epoch lease")]
    GlobalEStopActive,
    #[error("on-chain SAFETY_VETO active in safety epoch lease")]
    OnChainVetoActive,
    #[error("invalid on-chain anchor in safety epoch lease: {0}")]
    InvalidAnchor(String),
    #[error("invalid TTL configuration in safety epoch lease: {0}")]
    InvalidTtl(String),
    #[error("unknown lease signer key_id: {0}")]
    UnknownKey(String),
    #[error("invalid lease signature for key_id={key_id}: {reason}")]
    InvalidSignature { key_id: String, reason: String },
    #[error("insufficient valid lease signatures: got {got}, required {required}")]
    InsufficientThreshold { got: u32, required: u32 },
    #[error("safety epoch lease expired (wall clock)")]
    ExpiredWallClock,
    #[error("safety epoch lease expired (local monotonic clock)")]
    ExpiredMonotonic,
    #[error("safety epoch lease issued too far in the future beyond clock skew tolerance")]
    FutureIssued,
    #[error("block height replay detected: provided={provided}, last_seen={last_seen}")]
    BlockHeightReplay { provided: u64, last_seen: u64 },
    #[error(
        "epoch replay detected at height {height}: provided={provided}, last_seen={last_seen}"
    )]
    EpochReplay {
        height: u64,
        provided: u64,
        last_seen: u64,
    },
}

/// Individual Ed25519 signature entry supporting rotatable keys and M-of-N threshold signing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSignature {
    pub key_id: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

/// Cryptographically signed periodic safety lease anchored to Juno `xclock-heartbeat-supervisor`
/// and EVM `SafetyPlane.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyEpochLease {
    pub version: u32,
    pub epoch_id: u64,
    pub juno_block_height: u64,
    pub juno_block_time_secs: u64,
    pub juno_block_hash: String,
    pub evm_proof_hash: String,
    pub global_estop: bool,
    pub safety_veto_active: bool,
    #[serde(default)]
    pub local_estop_revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    pub issued_at_unix_secs: u64,
    pub ttl_secs: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_secs: u64,
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    pub signatures: Vec<LeaseSignature>,
}

fn default_clock_skew_secs() -> u64 {
    DEFAULT_MAX_CLOCK_SKEW_SECS
}

fn default_threshold() -> u32 {
    1
}

/// Computes the deterministic 32-byte proof hash passed to `SafetyPlane.sol::recordHeartbeat`
/// and embedded in [`SafetyEpochLease::evm_proof_hash`].
pub fn derive_evm_proof_hash(
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(EVM_HEARTBEAT_PROOF_DOMAIN);
    hasher.update(juno_block_height.to_le_bytes());
    hasher.update(juno_block_time_secs.to_le_bytes());
    hasher.update((juno_block_hash.len() as u32).to_le_bytes());
    hasher.update(juno_block_hash.as_bytes());
    hasher.finalize().into()
}

impl SafetyEpochLease {
    /// Produces the exact canonical binary signing payload shared across Rust and Python runtimes.
    ///
    /// Note: `local_estop_revoked` and `revocation_reason` are intentionally outside the
    /// distributor signature so a local `arkhe-safety-daemon` can immediately latch host-local
    /// revocation in shared memory without possessing the distributor's signing key.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            SAFETY_EPOCH_LEASE_DOMAIN.len()
                + 4
                + 8 * 6
                + 4 * 3
                + 2
                + self.juno_block_hash.len()
                + self.evm_proof_hash.len(),
        );
        buf.extend_from_slice(SAFETY_EPOCH_LEASE_DOMAIN);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.epoch_id.to_le_bytes());
        buf.extend_from_slice(&self.juno_block_height.to_le_bytes());
        buf.extend_from_slice(&self.juno_block_time_secs.to_le_bytes());
        buf.extend_from_slice(&(self.juno_block_hash.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.juno_block_hash.as_bytes());
        buf.extend_from_slice(&(self.evm_proof_hash.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.evm_proof_hash.as_bytes());
        buf.push(u8::from(self.global_estop));
        buf.push(u8::from(self.safety_veto_active));
        buf.extend_from_slice(&self.issued_at_unix_secs.to_le_bytes());
        buf.extend_from_slice(&self.ttl_secs.to_le_bytes());
        buf.extend_from_slice(&self.max_clock_skew_secs.to_le_bytes());
        buf.extend_from_slice(&self.threshold.to_le_bytes());
        buf
    }

    /// Appends an Ed25519 signature from `(key_id, signing_key)` over `canonical_signing_bytes()`.
    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let payload = self.canonical_signing_bytes();
        let sig = signing_key.sign(&payload);
        self.signatures.push(LeaseSignature {
            key_id: key_id.into(),
            verifying_key_hex: hex::encode(signing_key.verifying_key().as_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        });
    }

    /// Constructs a host-local immediate revocation record for shared memory (`Requisito 5`).
    pub fn local_revocation(reason: impl Into<String>, now_unix_secs: u64) -> Self {
        Self {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: u64::MAX,
            juno_block_height: 0,
            juno_block_time_secs: 0,
            juno_block_hash: String::new(),
            evm_proof_hash: String::new(),
            global_estop: true,
            safety_veto_active: false,
            local_estop_revoked: true,
            revocation_reason: Some(reason.into()),
            issued_at_unix_secs: now_unix_secs,
            ttl_secs: 0,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        }
    }
}

/// Fast-read atomic shared-memory / tmpfs bus for [`SafetyEpochLease`] records.
///
/// Writers use atomic temp-file + rename so readers never observe torn writes.
/// Readers execute pure local memory/tmpfs reads with zero network calls on the critical path.
#[derive(Debug, Clone)]
pub struct SharedMemoryLeaseBus {
    path: PathBuf,
}

impl SharedMemoryLeaseBus {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_env() -> Option<Self> {
        std::env::var(SAFETY_LEASE_BUS_PATH_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(Self::new)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically publishes a signed [`SafetyEpochLease`] to the shared-memory bus.
    pub fn write_lease(&self, lease: &SafetyEpochLease) -> Result<(), SafetyLeaseError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| SafetyLeaseError::Unavailable(e.to_string()))?;
            }
        }
        let encoded = serde_json::to_vec(lease)
            .map_err(|e| SafetyLeaseError::Corrupted(format!("encode failed: {e}")))?;
        let tmp_path = self.path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            current_unix_nanos()
        ));
        std::fs::write(&tmp_path, &encoded)
            .map_err(|e| SafetyLeaseError::Unavailable(e.to_string()))?;
        std::fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            SafetyLeaseError::Unavailable(e.to_string())
        })?;
        Ok(())
    }

    /// Reads the latest [`SafetyEpochLease`] from the local shared-memory bus (zero network I/O).
    pub fn read_lease(&self) -> Result<SafetyEpochLease, SafetyLeaseError> {
        let raw = std::fs::read(&self.path)
            .map_err(|e| SafetyLeaseError::Unavailable(format!("{}: {e}", self.path.display())))?;
        serde_json::from_slice::<SafetyEpochLease>(&raw)
            .map_err(|e| SafetyLeaseError::Corrupted(e.to_string()))
    }

    /// Immediately invalidates the host-local lease in shared memory upon local E-stop
    /// so all other processes on the same host fail closed without waiting for the next block.
    pub fn invalidate_local(&self, reason: impl Into<String>) -> Result<(), SafetyLeaseError> {
        let reason_str = reason.into();
        let now_unix = current_unix_secs();
        let revoked = match self.read_lease() {
            Ok(mut existing) => {
                existing.local_estop_revoked = true;
                existing.global_estop = true;
                existing.revocation_reason = Some(reason_str);
                existing
            }
            Err(_) => SafetyEpochLease::local_revocation(reason_str, now_unix),
        };
        self.write_lease(&revoked)
    }
}

#[derive(Debug, Default)]
struct ReplayAndMonotonicState {
    max_seen_height: u64,
    max_seen_epoch: u64,
    current_lease_key: Option<(u64, u64)>,
    current_lease_observed_at: Option<Instant>,
    current_lease_monotonic_budget_secs: u64,
}

/// Fail-closed local verifier for [`SafetyEpochLease`] with rotatable key registry,
/// M-of-N threshold enforcement, block-height anti-replay, and monotonic TTL expiry.
#[derive(Debug)]
pub struct SafetyEpochLeaseVerifier {
    trusted_keys: HashMap<String, VerifyingKey>,
    min_threshold: u32,
    bus: Option<SharedMemoryLeaseBus>,
    state: Mutex<ReplayAndMonotonicState>,
}

impl SafetyEpochLeaseVerifier {
    /// Creates a verifier with a trusted rotatable keyring and minimum signature threshold (`>= 1`).
    pub fn new(trusted_keys: HashMap<String, VerifyingKey>, min_threshold: u32) -> Self {
        Self {
            trusted_keys,
            min_threshold: min_threshold.max(1),
            bus: None,
            state: Mutex::new(ReplayAndMonotonicState::default()),
        }
    }

    /// Convenience constructor for a single trusted rotatable key.
    pub fn with_single_key(key_id: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        let mut keys = HashMap::new();
        keys.insert(key_id.into(), verifying_key);
        Self::new(keys, 1)
    }

    /// Binds this verifier to a fast-read [`SharedMemoryLeaseBus`].
    pub fn with_bus(mut self, bus: SharedMemoryLeaseBus) -> Self {
        self.bus = Some(bus);
        self
    }

    /// Returns the bound [`SharedMemoryLeaseBus`], if any.
    pub fn bus(&self) -> Option<&SharedMemoryLeaseBus> {
        self.bus.as_ref()
    }

    /// Reads the latest lease from the bound shared-memory bus and verifies it fail-closed
    /// using the current wall clock and monotonic clock.
    pub fn verify_from_bus(&self) -> Result<SafetyEpochLease, SafetyLeaseError> {
        let bus = self
            .bus
            .as_ref()
            .ok_or_else(|| SafetyLeaseError::Unavailable("lease bus not configured".into()))?;
        let lease = bus.read_lease()?;
        self.verify_lease_at(&lease, current_unix_secs(), Instant::now())?;
        Ok(lease)
    }

    /// Verifies a [`SafetyEpochLease`] at explicit `(now_unix_secs, now_monotonic)` timestamps.
    pub fn verify_lease_at(
        &self,
        lease: &SafetyEpochLease,
        now_unix_secs: u64,
        now_monotonic: Instant,
    ) -> Result<(), SafetyLeaseError> {
        if lease.version != SAFETY_EPOCH_LEASE_VERSION {
            return Err(SafetyLeaseError::UnsupportedVersion(lease.version));
        }

        // Host-local E-stop revocation has immediate precedence.
        if lease.local_estop_revoked {
            return Err(SafetyLeaseError::LocalEStopRevoked(
                lease
                    .revocation_reason
                    .clone()
                    .unwrap_or_else(|| "local_estop".into()),
            ));
        }
        if lease.global_estop {
            return Err(SafetyLeaseError::GlobalEStopActive);
        }
        if lease.safety_veto_active {
            return Err(SafetyLeaseError::OnChainVetoActive);
        }

        // Validate on-chain anchors (`xclock-heartbeat-supervisor` + `SafetyPlane.sol`).
        if lease.juno_block_height == 0 || lease.juno_block_time_secs == 0 {
            return Err(SafetyLeaseError::InvalidAnchor(
                "juno block height/time must be non-zero".into(),
            ));
        }
        if lease.juno_block_hash.trim().is_empty() {
            return Err(SafetyLeaseError::InvalidAnchor(
                "juno_block_hash must be non-empty".into(),
            ));
        }
        validate_evm_proof_hash(&lease.evm_proof_hash)?;

        if lease.ttl_secs == 0 {
            return Err(SafetyLeaseError::InvalidTtl(
                "ttl_secs must be greater than zero".into(),
            ));
        }

        // Verify rotatable keys and threshold signatures.
        let required_threshold = lease.threshold.max(self.min_threshold);
        let payload = lease.canonical_signing_bytes();
        let mut seen_key_ids = HashSet::new();
        let mut valid_sigs: u32 = 0;

        for sig_entry in &lease.signatures {
            if !seen_key_ids.insert(sig_entry.key_id.as_str()) {
                return Err(SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: "duplicate_key_id".into(),
                });
            }
            let trusted_vk = self
                .trusted_keys
                .get(&sig_entry.key_id)
                .ok_or_else(|| SafetyLeaseError::UnknownKey(sig_entry.key_id.clone()))?;
            let expected_vk_hex = hex::encode(trusted_vk.as_bytes());
            if sig_entry.verifying_key_hex != expected_vk_hex {
                return Err(SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: "verifying_key_mismatch".into(),
                });
            }
            let sig_bytes = hex::decode(sig_entry.signature_hex.trim()).map_err(|_| {
                SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: "invalid_signature_hex".into(),
                }
            })?;
            let sig_arr: [u8; 64] =
                sig_bytes
                    .try_into()
                    .map_err(|_| SafetyLeaseError::InvalidSignature {
                        key_id: sig_entry.key_id.clone(),
                        reason: "invalid_signature_length".into(),
                    })?;
            let signature = Signature::from_bytes(&sig_arr);
            trusted_vk
                .verify_strict(&payload, &signature)
                .map_err(|e| SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: e.to_string(),
                })?;
            valid_sigs = valid_sigs.saturating_add(1);
        }

        if valid_sigs < required_threshold {
            return Err(SafetyLeaseError::InsufficientThreshold {
                got: valid_sigs,
                required: required_threshold,
            });
        }

        // Bounded clock-drift wall-clock validation.
        if now_unix_secs.saturating_add(lease.max_clock_skew_secs) < lease.issued_at_unix_secs {
            return Err(SafetyLeaseError::FutureIssued);
        }
        let max_valid_unix = lease
            .issued_at_unix_secs
            .saturating_add(lease.ttl_secs)
            .saturating_add(lease.max_clock_skew_secs);
        if now_unix_secs > max_valid_unix {
            return Err(SafetyLeaseError::ExpiredWallClock);
        }

        // Anti-replay block-height / epoch monotonicity + monotonic local TTL enforcement.
        let mut state = self.state.lock().unwrap();
        if lease.juno_block_height < state.max_seen_height {
            return Err(SafetyLeaseError::BlockHeightReplay {
                provided: lease.juno_block_height,
                last_seen: state.max_seen_height,
            });
        }
        if lease.juno_block_height == state.max_seen_height && lease.epoch_id < state.max_seen_epoch
        {
            return Err(SafetyLeaseError::EpochReplay {
                height: lease.juno_block_height,
                provided: lease.epoch_id,
                last_seen: state.max_seen_epoch,
            });
        }

        let lease_key = (lease.juno_block_height, lease.epoch_id);
        if state.current_lease_key != Some(lease_key) {
            state.max_seen_height = lease.juno_block_height;
            state.max_seen_epoch = lease.epoch_id;
            state.current_lease_key = Some(lease_key);
            state.current_lease_observed_at = Some(now_monotonic);
            let remaining_wall = max_valid_unix.saturating_sub(now_unix_secs);
            state.current_lease_monotonic_budget_secs =
                remaining_wall.min(lease.ttl_secs.saturating_add(lease.max_clock_skew_secs));
        } else if let Some(observed_at) = state.current_lease_observed_at {
            let elapsed_secs = now_monotonic
                .saturating_duration_since(observed_at)
                .as_secs();
            if elapsed_secs > state.current_lease_monotonic_budget_secs {
                return Err(SafetyLeaseError::ExpiredMonotonic);
            }
        }

        Ok(())
    }
}

fn validate_evm_proof_hash(raw: &str) -> Result<(), SafetyLeaseError> {
    let trimmed = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    let bytes = hex::decode(trimmed)
        .map_err(|_| SafetyLeaseError::InvalidAnchor("evm_proof_hash is not valid hex".into()))?;
    if bytes.len() != 32 {
        return Err(SafetyLeaseError::InvalidAnchor(
            "evm_proof_hash must be 32 bytes".into(),
        ));
    }
    if bytes.iter().all(|&b| b == 0) {
        return Err(SafetyLeaseError::InvalidAnchor(
            "evm_proof_hash must be non-zero".into(),
        ));
    }
    Ok(())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn make_signed_lease(
        height: u64,
        epoch_id: u64,
        issued_at: u64,
        ttl_secs: u64,
        key_id: &str,
        signing_key: &SigningKey,
    ) -> SafetyEpochLease {
        let proof = derive_evm_proof_hash(height, issued_at, "abc123blockhash");
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id,
            juno_block_height: height,
            juno_block_time_secs: issued_at,
            juno_block_hash: "abc123blockhash".into(),
            evm_proof_hash: hex::encode(proof),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: issued_at,
            ttl_secs,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        lease.sign_with(key_id, signing_key);
        lease
    }

    #[test]
    fn accepts_valid_signed_lease_and_rotatable_threshold_keys() {
        let k1 = SigningKey::from_bytes(&[0x11u8; 32]);
        let k2 = SigningKey::from_bytes(&[0x22u8; 32]);
        let mut keys = HashMap::new();
        keys.insert("signer-v1".into(), k1.verifying_key());
        keys.insert("signer-v2".into(), k2.verifying_key());

        let verifier = SafetyEpochLeaseVerifier::new(keys, 2);
        let now_unix = 1_700_000_100;
        let now_mono = Instant::now();

        let mut lease = make_signed_lease(100, 1, now_unix, 15, "signer-v1", &k1);
        lease.threshold = 2;
        // Re-sign with threshold=2 for both signers
        lease.signatures.clear();
        lease.sign_with("signer-v1", &k1);
        assert!(matches!(
            verifier.verify_lease_at(&lease, now_unix, now_mono),
            Err(SafetyLeaseError::InsufficientThreshold {
                got: 1,
                required: 2
            })
        ));

        lease.sign_with("signer-v2", &k2);
        verifier
            .verify_lease_at(&lease, now_unix + 2, now_mono)
            .expect("2-of-2 threshold lease must verify");
    }

    #[test]
    fn adversarial_rejects_expired_invalid_sig_unknown_key_veto_and_height_replay() {
        let k1 = SigningKey::from_bytes(&[0x33u8; 32]);
        let unknown = SigningKey::from_bytes(&[0x44u8; 32]);
        let verifier = SafetyEpochLeaseVerifier::with_single_key("signer-v1", k1.verifying_key());
        let now_unix = 1_700_000_200;
        let now_mono = Instant::now();

        // 1. Valid lease at height 500 advances watermark
        let lease_500 = make_signed_lease(500, 10, now_unix, 10, "signer-v1", &k1);
        verifier
            .verify_lease_at(&lease_500, now_unix, now_mono)
            .expect("height 500 should pass");

        // 2. Expired wall clock (beyond ttl + skew)
        assert_eq!(
            verifier.verify_lease_at(&lease_500, now_unix + 16, now_mono),
            Err(SafetyLeaseError::ExpiredWallClock)
        );

        // 3. Expired local monotonic clock even if wall clock is frozen/stepped backwards
        assert_eq!(
            verifier.verify_lease_at(&lease_500, now_unix, now_mono + Duration::from_secs(20)),
            Err(SafetyLeaseError::ExpiredMonotonic)
        );

        // 4. Block height replay attack (height 499 < 500)
        let replay_499 = make_signed_lease(499, 11, now_unix, 10, "signer-v1", &k1);
        assert_eq!(
            verifier.verify_lease_at(&replay_499, now_unix, now_mono),
            Err(SafetyLeaseError::BlockHeightReplay {
                provided: 499,
                last_seen: 500
            })
        );

        // 5. Tampered signature
        let mut tampered = make_signed_lease(501, 11, now_unix, 10, "signer-v1", &k1);
        tampered.juno_block_height = 502;
        assert!(matches!(
            verifier.verify_lease_at(&tampered, now_unix, now_mono),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));

        // 6. Unknown signer key
        let unknown_lease = make_signed_lease(502, 12, now_unix, 10, "rogue-key", &unknown);
        assert_eq!(
            verifier.verify_lease_at(&unknown_lease, now_unix, now_mono),
            Err(SafetyLeaseError::UnknownKey("rogue-key".into()))
        );

        // 7. On-chain SAFETY_VETO active
        let mut vetoed = make_signed_lease(503, 13, now_unix, 10, "signer-v1", &k1);
        vetoed.safety_veto_active = true;
        vetoed.signatures.clear();
        vetoed.sign_with("signer-v1", &k1);
        assert_eq!(
            verifier.verify_lease_at(&vetoed, now_unix, now_mono),
            Err(SafetyLeaseError::OnChainVetoActive)
        );
    }

    #[test]
    fn shared_memory_bus_local_estop_invalidation_blocks_immediately() {
        let k1 = SigningKey::from_bytes(&[0x55u8; 32]);
        let path = std::env::temp_dir().join(format!(
            "arkhe-lease-bus-test-{}-{}.json",
            std::process::id(),
            current_unix_nanos()
        ));
        let bus = SharedMemoryLeaseBus::new(&path);
        let verifier = SafetyEpochLeaseVerifier::with_single_key("signer-v1", k1.verifying_key())
            .with_bus(bus.clone());

        let now = current_unix_secs();
        let lease = make_signed_lease(1000, 1, now, 30, "signer-v1", &k1);
        bus.write_lease(&lease).unwrap();
        verifier.verify_from_bus().expect("nominal lease must pass");

        // Local E-stop invalidates shared-memory lease immediately without waiting for next block
        bus.invalidate_local("local_hardware_estop").unwrap();
        assert!(matches!(
            verifier.verify_from_bus(),
            Err(SafetyLeaseError::LocalEStopRevoked(msg)) if msg == "local_hardware_estop"
        ));

        // Corrupted file fails closed
        std::fs::write(&path, b"{not valid json").unwrap();
        assert!(matches!(
            verifier.verify_from_bus(),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        let _ = std::fs::remove_file(&path);
    }
}
