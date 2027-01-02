//! Offline verification of signed corpus snapshot checkpoints.
//!
//! Binds a tenant's immutable corpus MMR root and leaf count to an Ed25519
//! signature from a pinned snapshot authority so retrieval pipelines never
//! trust unauthenticated MMR roots.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Domain separation prefix for signed corpus snapshot checkpoints.
pub const SNAPSHOT_CHECKPOINT_DOMAIN: &[u8] = b"AKG:SNAPSHOT:CHECKPOINT:v1\0";
/// Current schema version for [`SignedSnapshotCheckpoint`].
pub const SNAPSHOT_CHECKPOINT_VERSION: u8 = 1;

/// Signed commitment authenticating a tenant's corpus snapshot MMR root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSnapshotCheckpoint {
    pub version: u8,
    pub tenant_id: String,
    pub snapshot_id: String,
    pub mmr_root: [u8; 32],
    pub leaf_count: usize,
    pub issued_at: u64,
    pub key_id: String,
    pub signature_hex: String,
}

/// Trust policy pinning authorized Ed25519 public keys for corpus snapshot checkpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCheckpointTrust {
    /// Pinned Ed25519 verifying keys keyed by `key_id`.
    pub trusted_keys: BTreeMap<String, [u8; 32]>,
    /// Optional minimum acceptable `issued_at` Unix timestamp.
    #[serde(default)]
    pub earliest_issued_at: u64,
    /// Optional maximum acceptable `issued_at` Unix timestamp (`0` disables upper bound).
    #[serde(default)]
    pub latest_issued_at: u64,
}

impl SnapshotCheckpointTrust {
    pub fn single_key(key_id: impl Into<String>, public_key: [u8; 32]) -> Self {
        let mut trusted_keys = BTreeMap::new();
        trusted_keys.insert(key_id.into(), public_key);
        Self {
            trusted_keys,
            earliest_issued_at: 0,
            latest_issued_at: 0,
        }
    }
}

impl SignedSnapshotCheckpoint {
    /// Deterministic domain-separated bytes signed by the snapshot authority.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            SNAPSHOT_CHECKPOINT_DOMAIN.len()
                + 1
                + 8
                + self.tenant_id.len()
                + 8
                + self.snapshot_id.len()
                + 32
                + 8
                + 8
                + 8
                + self.key_id.len(),
        );
        out.extend_from_slice(SNAPSHOT_CHECKPOINT_DOMAIN);
        out.push(self.version);
        out.extend_from_slice(&(self.tenant_id.len() as u64).to_be_bytes());
        out.extend_from_slice(self.tenant_id.as_bytes());
        out.extend_from_slice(&(self.snapshot_id.len() as u64).to_be_bytes());
        out.extend_from_slice(self.snapshot_id.as_bytes());
        out.extend_from_slice(&self.mmr_root);
        out.extend_from_slice(&(self.leaf_count as u64).to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&(self.key_id.len() as u64).to_be_bytes());
        out.extend_from_slice(self.key_id.as_bytes());
        out
    }

    /// Construct and sign a snapshot checkpoint with an Ed25519 signing key.
    pub fn sign(
        tenant_id: impl Into<String>,
        snapshot_id: impl Into<String>,
        mmr_root: [u8; 32],
        leaf_count: usize,
        issued_at: u64,
        key_id: impl Into<String>,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<Self, String> {
        use ed25519_dalek::Signer as _;
        let mut checkpoint = Self {
            version: SNAPSHOT_CHECKPOINT_VERSION,
            tenant_id: tenant_id.into(),
            snapshot_id: snapshot_id.into(),
            mmr_root,
            leaf_count,
            issued_at,
            key_id: key_id.into(),
            signature_hex: String::new(),
        };
        checkpoint.validate_fields()?;
        let sig = signing_key.sign(&checkpoint.signing_bytes());
        checkpoint.signature_hex = hex::encode(sig.to_bytes());
        Ok(checkpoint)
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.version != SNAPSHOT_CHECKPOINT_VERSION {
            return Err(format!(
                "unsupported snapshot checkpoint version {}",
                self.version
            ));
        }
        if self.tenant_id.trim().is_empty() {
            return Err("snapshot checkpoint tenant_id must not be empty".into());
        }
        if self.snapshot_id.trim().is_empty() {
            return Err("snapshot checkpoint snapshot_id must not be empty".into());
        }
        if self.key_id.trim().is_empty() {
            return Err("snapshot checkpoint key_id must not be empty".into());
        }
        if self.mmr_root == [0u8; 32] {
            return Err("snapshot checkpoint mmr_root must not be zero".into());
        }
        if self.leaf_count == 0 {
            return Err("snapshot checkpoint leaf_count must be greater than zero".into());
        }
        if self.issued_at == 0 {
            return Err("snapshot checkpoint issued_at must be greater than zero".into());
        }
        Ok(())
    }

    /// Verify the snapshot checkpoint offline against a pinned [`SnapshotCheckpointTrust`].
    pub fn verify(
        &self,
        expected_tenant: &str,
        expected_root: &[u8; 32],
        expected_leaf_count: Option<usize>,
        trust: &SnapshotCheckpointTrust,
    ) -> Result<(), String> {
        self.validate_fields()?;
        if self.tenant_id != expected_tenant {
            return Err("snapshot checkpoint tenant_id mismatch".into());
        }
        if &self.mmr_root != expected_root {
            return Err("snapshot checkpoint mmr_root mismatch".into());
        }
        if let Some(count) = expected_leaf_count {
            if self.leaf_count != count {
                return Err("snapshot checkpoint leaf_count mismatch".into());
            }
        }
        if self.issued_at < trust.earliest_issued_at {
            return Err("snapshot checkpoint issued_at before earliest allowed time".into());
        }
        if trust.latest_issued_at > 0 && self.issued_at > trust.latest_issued_at {
            return Err("snapshot checkpoint issued_at after latest allowed time".into());
        }
        let pk_bytes = trust
            .trusted_keys
            .get(&self.key_id)
            .ok_or_else(|| format!("untrusted snapshot checkpoint key_id {}", self.key_id))?;
        if *pk_bytes == [0u8; 32] {
            return Err("pinned snapshot checkpoint public key is zero".into());
        }
        let vk = VerifyingKey::from_bytes(pk_bytes)
            .map_err(|_| "invalid pinned snapshot checkpoint Ed25519 public key".to_string())?;
        if vk.is_weak() {
            return Err("weak pinned snapshot checkpoint Ed25519 public key".into());
        }
        let sig_bytes = crate::decode_strict_lower_hex(&self.signature_hex)
            .map_err(|_| "invalid snapshot checkpoint signature hex".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "snapshot checkpoint signature must be 64 bytes".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&self.signing_bytes(), &sig)
            .map_err(|_| "snapshot checkpoint Ed25519 signature verification failed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn signed_snapshot_checkpoint_verifies_and_rejects_forgery() {
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let trust = SnapshotCheckpointTrust::single_key("snap-k1", sk.verifying_key().to_bytes());
        let root = [0xABu8; 32];
        let cp = SignedSnapshotCheckpoint::sign(
            "tenant-a",
            "snap-2026-01",
            root,
            4,
            1_760_000_000,
            "snap-k1",
            &sk,
        )
        .unwrap();

        cp.verify("tenant-a", &root, Some(4), &trust).unwrap();

        // Wrong tenant rejected.
        assert!(cp.verify("tenant-b", &root, Some(4), &trust).is_err());
        // Wrong root rejected.
        let mut bad_root = root;
        bad_root[0] ^= 1;
        assert!(cp.verify("tenant-a", &bad_root, Some(4), &trust).is_err());
        // Wrong leaf count rejected.
        assert!(cp.verify("tenant-a", &root, Some(5), &trust).is_err());
        // Tampered signature rejected.
        let mut tampered = cp.clone();
        tampered.snapshot_id = "snap-forged".into();
        assert!(tampered.verify("tenant-a", &root, Some(4), &trust).is_err());
        // Untrusted key rejected.
        let rogue = SigningKey::from_bytes(&[0x99u8; 32]);
        let rogue_trust =
            SnapshotCheckpointTrust::single_key("snap-k1", rogue.verifying_key().to_bytes());
        assert!(cp.verify("tenant-a", &root, Some(4), &rogue_trust).is_err());
    }

    #[test]
    fn rejects_malleable_signature_hex_whitespace_uppercase_and_prefix() {
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let trust = SnapshotCheckpointTrust::single_key("snap-k1", sk.verifying_key().to_bytes());
        let root = [0xABu8; 32];
        let cp = SignedSnapshotCheckpoint::sign(
            "tenant-a",
            "snap-2026-01",
            root,
            4,
            1_760_000_000,
            "snap-k1",
            &sk,
        )
        .unwrap();

        let mut upper = cp.clone();
        upper.signature_hex = upper.signature_hex.to_uppercase();
        assert!(
            upper.verify("tenant-a", &root, Some(4), &trust).is_err(),
            "signature_hex em maiúsculas deve falhar fechado"
        );

        let mut padded = cp.clone();
        padded.signature_hex = format!(" {}\n", padded.signature_hex);
        assert!(
            padded.verify("tenant-a", &root, Some(4), &trust).is_err(),
            "signature_hex com espaços/quebra de linha deve falhar fechado"
        );

        let mut prefixed = cp;
        prefixed.signature_hex = format!("0x{}", prefixed.signature_hex);
        assert!(
            prefixed.verify("tenant-a", &root, Some(4), &trust).is_err(),
            "signature_hex com prefixo 0x deve falhar fechado"
        );
    }
}
