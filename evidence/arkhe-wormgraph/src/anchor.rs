use crate::regenerate::{AnchorError, CheckpointAnchor, CheckpointBinding};
use arkhe_core::{canonical::encode_value, Digest32};
pub use arkhe_verify_core::rfc3161::format_generalized_time;
use arkhe_verify_core::{
    release_keyset::{admit_with_domain, message_with_domain, DelegateSignature},
    rfc3161::verify_rfc3161_cms_token,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

const CHECKPOINT_DOMAIN: &[u8] = b"AKG:WORMGRAPH:CHECKPOINT:v1\0";
const WITNESS_DIGEST_DOMAIN: &[u8] = b"AKG:WORMGRAPH:WITNESS-DIGEST:v1\0";
pub const WITNESS_SIG_DOMAIN: &[u8] = b"AKG:WORMGRAPH:WITNESS:v1\0";
const TIMESTAMP_DOMAIN: &[u8] = b"AKG:WORMGRAPH:TIMESTAMP:v1\0";
const WITNESS_TIMESTAMP_DOMAIN: &[u8] = b"AKG:WORMGRAPH:WITNESS-TS:v1\0";
const RFC3161_ATTESTATION_DOMAIN: &[u8] = b"AKG:WORMGRAPH:RFC3161-TS:v1\0";
const MAX_ROTATED_KEYS: usize = 64;
const MAX_AUTHORITIES: usize = 64;
#[cfg(all(test, feature = "dev-insecure-anchors"))]
const MAX_RFC3161_DER_BYTES: usize = 64 * 1024;

/// DER-encoded OID for SHA-256 (2.16.840.1.101.3.4.2.1).
const SHA256_OID_DER: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];

fn default_true() -> bool {
    true
}

/// A pinned Ed25519 key with an explicit validity window and optional revocation timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

impl TrustedKey {
    pub fn validate(&self) -> Result<VerifyingKey, AnchorError> {
        if self.key_id.trim().is_empty() || self.valid_from > self.valid_until {
            return Err(AnchorError("invalid trusted key metadata".into()));
        }
        if self.public_key == [0; 32] {
            return Err(AnchorError("zero trusted key".into()));
        }
        let key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| AnchorError("invalid trusted key".into()))?;
        if key.is_weak() {
            return Err(AnchorError("weak trusted key".into()));
        }
        Ok(key)
    }

    pub fn is_active_at(&self, timestamp: u64) -> bool {
        timestamp >= self.valid_from
            && timestamp <= self.valid_until
            && self.revoked_at.is_none_or(|rev| timestamp < rev)
    }
}

/// Trust anchor policy for external timestamp proofs (RFC 3161 CMS TSA or witness cosignature).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampAuthorityTrust {
    /// Pinned authority/witness verifying keys (`authority_id -> [u8; 32]`) for dev/witness proofs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_authorities: BTreeMap<String, [u8; 32]>,
    /// Pinned X.509 TSA root CA DER certificates (hex-encoded) for real RFC 3161 CMS verification.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_tsa_root_certs_der_hex: Vec<String>,
    /// Maximum allowed absolute skew in seconds between `checkpoint.issued_at` and external time.
    pub max_skew_secs: u64,
    /// When true (default), a missing `timestamp_proof` is rejected.
    #[serde(default = "default_true")]
    pub required: bool,
    /// When true (default and required in production custody), Ed25519-only tokens and witness
    /// cosignatures are rejected and a real RFC 3161 CMS `TimeStampToken` verified against
    /// `pinned_tsa_root_certs_der_hex` is mandatory.
    #[serde(default = "default_true")]
    pub require_rfc3161_cms: bool,
}

/// External timestamp proof attached over a `SignedCheckpoint` root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum TimestampProof {
    /// Independent witness Ed25519 cosignature over checkpoint root, log_id, leaf_count, and timestamp.
    WitnessCosignature {
        witness_id: String,
        timestamp: u64,
        signature_hex: String,
    },
    /// Legacy dev-only RFC 3161 `TSTInfo` DER token authenticated by a local Ed25519 key.
    /// Rejected when `require_rfc3161_cms` is true.
    Rfc3161Token {
        tsa_id: String,
        token_der_hex: String,
        gen_time: u64,
        message_imprint_hex: String,
        tsa_signature_hex: String,
    },
    /// Production RFC 3161 CMS `SignedData` `TimeStampToken` verified offline against pinned
    /// TSA X.509 root CA certificates and the checkpoint SHA-256 `messageImprint`.
    Rfc3161CmsToken {
        tsa_id: String,
        token_der_hex: String,
        gen_time: u64,
        message_imprint_hex: String,
    },
}

fn der_encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push(tag);
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push((value.len() & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

/// Build a canonical RFC 3161 `TSTInfo` DER structure binding a SHA-256 `message_imprint`
/// and UTC `gen_time` (Unix seconds).
pub fn build_rfc3161_tst_info_der(
    message_imprint: &[u8; 32],
    serial_number: u64,
    gen_time: u64,
) -> Vec<u8> {
    let version = der_encode_tlv(0x02, &[0x01]);
    let policy = der_encode_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01],
    );
    let mut alg_body = Vec::from(SHA256_OID_DER);
    alg_body.extend_from_slice(&[0x05, 0x00]);
    let alg_id = der_encode_tlv(0x30, &alg_body);
    let mut imprint_body = alg_id;
    imprint_body.extend_from_slice(&der_encode_tlv(0x04, message_imprint));
    let msg_imprint = der_encode_tlv(0x30, &imprint_body);
    let mut serial_bytes = serial_number.to_be_bytes().to_vec();
    while serial_bytes.len() > 1 && serial_bytes[0] == 0 {
        serial_bytes.remove(0);
    }
    if serial_bytes[0] & 0x80 != 0 {
        serial_bytes.insert(0, 0x00);
    }
    let serial = der_encode_tlv(0x02, &serial_bytes);
    let gen_time_str = format_generalized_time(gen_time);
    let gen_time_tlv = der_encode_tlv(0x18, gen_time_str.as_bytes());

    let mut body = Vec::new();
    body.extend_from_slice(&version);
    body.extend_from_slice(&policy);
    body.extend_from_slice(&msg_imprint);
    body.extend_from_slice(&serial);
    body.extend_from_slice(&gen_time_tlv);
    der_encode_tlv(0x30, &body)
}

#[cfg(all(test, feature = "dev-insecure-anchors"))]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(all(test, feature = "dev-insecure-anchors"))]
fn verify_rfc3161_der(
    der: &[u8],
    expected_imprint: &[u8; 32],
    expected_gen_time: u64,
) -> Result<(), AnchorError> {
    if der.is_empty() || der.len() > MAX_RFC3161_DER_BYTES || der[0] != 0x30 {
        return Err(AnchorError("malformed RFC 3161 DER structure".into()));
    }
    if !contains_subslice(der, SHA256_OID_DER) {
        return Err(AnchorError("RFC 3161 token missing SHA-256 OID".into()));
    }
    let expected_imprint_tlv = der_encode_tlv(0x04, expected_imprint);
    if !contains_subslice(der, &expected_imprint_tlv) {
        return Err(AnchorError(
            "RFC 3161 token messageImprint does not match checkpoint root".into(),
        ));
    }
    let gen_time_str = format_generalized_time(expected_gen_time);
    let expected_time_tlv = der_encode_tlv(0x18, gen_time_str.as_bytes());
    if !contains_subslice(der, &expected_time_tlv) {
        return Err(AnchorError(
            "RFC 3161 token genTime does not match declared timestamp".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessCosignature {
    pub public_key: [u8; 32],
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessQuorumTrust {
    pub witness_public_keys: Vec<[u8; 32]>,
    pub threshold: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalTimestampProof {
    pub tsa_id: String,
    pub tsa_public_key: [u8; 32],
    pub checkpoint_digest: [u8; 32],
    pub timestamp_secs: u64,
    pub nonce: [u8; 32],
    pub signature_hex: String,
}

impl ExternalTimestampProof {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = TIMESTAMP_DOMAIN.to_vec();
        bytes.extend(encode_value(&json!({
            "tsa_id": &self.tsa_id,
            "tsa_public_key": hex::encode(self.tsa_public_key),
            "checkpoint_digest": hex::encode(self.checkpoint_digest),
            "timestamp_secs": self.timestamp_secs,
            "nonce": hex::encode(self.nonce),
        })));
        bytes
    }

    pub fn sign(
        tsa_id: String,
        checkpoint_digest: [u8; 32],
        timestamp_secs: u64,
        nonce: [u8; 32],
        tsa_key: &SigningKey,
    ) -> Self {
        let mut proof = Self {
            tsa_id,
            tsa_public_key: tsa_key.verifying_key().to_bytes(),
            checkpoint_digest,
            timestamp_secs,
            nonce,
            signature_hex: String::new(),
        };
        let sig = tsa_key.sign(&proof.signing_bytes());
        proof.signature_hex = hex::encode(sig.to_bytes());
        proof
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampTrust {
    pub allowed_tsa_keys: Vec<[u8; 32]>,
    pub max_clock_skew_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointTrust {
    pub log_id: [u8; 32],
    pub public_key: [u8; 32],
    pub tenant_id: String,
    pub stream_id: String,
    pub minimum_leaf_count: u64,
    pub maximum_leaf_count: u64,
    pub earliest_issued_at: u64,
    pub latest_issued_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotated_keys: Vec<TrustedKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_quorum: Option<WitnessQuorumTrust>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_trust: Option<TimestampTrust>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_authority: Option<TimestampAuthorityTrust>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    pub tenant_id: String,
    pub stream_id: String,
    pub leaf_count: u64,
    pub mmr_size: u64,
    pub root: [u8; 32],
    pub peaks: Vec<[u8; 32]>,
    pub profile_digest: [u8; 32],
    pub covered_up_to: [u8; 32],
    pub log_id: [u8; 32],
    pub issued_at: u64,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_signatures: Vec<WitnessCosignature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_timestamp: Option<ExternalTimestampProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_proof: Option<TimestampProof>,
}

impl SignedCheckpoint {
    pub fn from_binding(
        binding: &CheckpointBinding,
        log_id: [u8; 32],
        issued_at: u64,
        signature_hex: String,
    ) -> Self {
        Self {
            tenant_id: binding.tenant_id.clone(),
            stream_id: binding.stream_id.clone(),
            leaf_count: binding.leaf_count,
            mmr_size: binding.mmr_size,
            root: binding.root.0,
            peaks: binding.peaks.iter().map(|peak| peak.0).collect(),
            profile_digest: binding.profile_digest.0,
            covered_up_to: binding.covered_up_to.0,
            log_id,
            issued_at,
            signature_hex,
            key_id: None,
            witness_signatures: Vec::new(),
            external_timestamp: None,
            timestamp_proof: None,
        }
    }

    /// Canonical 32-byte digest of this checkpoint cosigned by external witnesses and TSAs.
    pub fn checkpoint_digest(&self) -> [u8; 32] {
        Digest32::blake3(WITNESS_DIGEST_DOMAIN, &self.signing_bytes()).0
    }

    /// Canonical signing bytes for an external witness cosignature over this checkpoint's digest.
    pub fn witness_cosign_payload(&self) -> Vec<u8> {
        message_with_domain(WITNESS_SIG_DOMAIN, &self.checkpoint_digest())
    }

    /// Produce an external witness cosignature over this checkpoint's digest.
    pub fn sign_witness(&self, witness_key: &SigningKey) -> WitnessCosignature {
        let msg = self.witness_cosign_payload();
        let sig = witness_key.sign(&msg);
        WitnessCosignature {
            public_key: witness_key.verifying_key().to_bytes(),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    /// Produce an external trusted timestamp proof over this checkpoint's digest.
    pub fn sign_timestamp(
        &self,
        tsa_id: String,
        timestamp_secs: u64,
        nonce: [u8; 32],
        tsa_key: &SigningKey,
    ) -> ExternalTimestampProof {
        ExternalTimestampProof::sign(
            tsa_id,
            self.checkpoint_digest(),
            timestamp_secs,
            nonce,
            tsa_key,
        )
    }

    pub fn binding(&self) -> CheckpointBinding {
        CheckpointBinding {
            tenant_id: self.tenant_id.clone(),
            stream_id: self.stream_id.clone(),
            leaf_count: self.leaf_count,
            mmr_size: self.mmr_size,
            root: arkhe_core::Digest32(self.root),
            peaks: self
                .peaks
                .iter()
                .map(|peak| arkhe_core::Digest32(*peak))
                .collect(),
            profile_digest: arkhe_core::Digest32(self.profile_digest),
            covered_up_to: arkhe_core::Digest32(self.covered_up_to),
        }
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let peaks: Vec<String> = self.peaks.iter().map(hex::encode).collect();
        let mut bytes = CHECKPOINT_DOMAIN.to_vec();
        let mut value = json!({
            "profile": "arkhe-mmr@1",
            "tenant_id": &self.tenant_id,
            "stream_id": &self.stream_id,
            "leaf_count": self.leaf_count,
            "mmr_size": self.mmr_size,
            "root": hex::encode(self.root),
            "peaks": peaks,
            "profile_digest": hex::encode(self.profile_digest),
            "covered_up_to": hex::encode(self.covered_up_to),
            "log_id": hex::encode(self.log_id),
            "issued_at": self.issued_at
        });
        if let Some(ref key_id) = self.key_id {
            value
                .as_object_mut()
                .expect("json object")
                .insert("key_id".into(), json!(key_id));
        }
        bytes.extend(encode_value(&value));
        bytes
    }

    /// SHA-256 imprint over the canonical checkpoint signing bytes for RFC 3161 timestamping.
    pub fn timestamp_imprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.signing_bytes());
        hasher.finalize().into()
    }

    /// Domain-separated payload signed by an independent witness cosigning the checkpoint root.
    pub fn witness_signing_bytes(&self, timestamp: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(WITNESS_TIMESTAMP_DOMAIN.len() + 80);
        out.extend_from_slice(WITNESS_TIMESTAMP_DOMAIN);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.log_id);
        out.extend_from_slice(&self.leaf_count.to_be_bytes());
        out.extend_from_slice(&timestamp.to_be_bytes());
        out
    }

    /// Domain-separated payload signed by a pinned TSA verifying key over an RFC 3161 DER token.
    pub fn rfc3161_signing_bytes(token_der: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(token_der);
        let digest: [u8; 32] = hasher.finalize().into();
        let mut out = Vec::with_capacity(RFC3161_ATTESTATION_DOMAIN.len() + 32);
        out.extend_from_slice(RFC3161_ATTESTATION_DOMAIN);
        out.extend_from_slice(&digest);
        out
    }

    fn verify_log_signature(&self, trust: &CheckpointTrust) -> Result<(), AnchorError> {
        let raw = hex::decode(&self.signature_hex)
            .map_err(|_| AnchorError("invalid signature hex".into()))?;
        let signature = Signature::from_slice(&raw)
            .map_err(|_| AnchorError("invalid signature length".into()))?;
        let payload = self.signing_bytes();

        if !trust.rotated_keys.is_empty() {
            if trust.rotated_keys.len() > MAX_ROTATED_KEYS {
                return Err(AnchorError("rotated keyset exceeds bounds".into()));
            }
            let mut seen_ids = HashSet::with_capacity(trust.rotated_keys.len());
            for entry in &trust.rotated_keys {
                entry.validate()?;
                if !seen_ids.insert(entry.key_id.as_str()) {
                    return Err(AnchorError("duplicate key_id in rotated_keys".into()));
                }
            }
            if let Some(ref kid) = self.key_id {
                let entry = trust
                    .rotated_keys
                    .iter()
                    .find(|k| k.key_id == *kid)
                    .ok_or_else(|| AnchorError("unknown checkpoint key_id".into()))?;
                if !entry.is_active_at(self.issued_at) {
                    return Err(AnchorError(
                        "checkpoint signing key expired or revoked for issued_at".into(),
                    ));
                }
                let key = entry.validate()?;
                return key
                    .verify_strict(&payload, &signature)
                    .map_err(|_| AnchorError("checkpoint signature rejected".into()));
            }
            for entry in &trust.rotated_keys {
                if !entry.is_active_at(self.issued_at) {
                    continue;
                }
                let key = entry.validate()?;
                if key.verify_strict(&payload, &signature).is_ok() {
                    return Ok(());
                }
            }
            return Err(AnchorError(
                "checkpoint signature rejected or key expired/revoked".into(),
            ));
        }

        if trust.public_key == [0; 32] {
            return Err(AnchorError(
                "checkpoint trust binding or bounds rejected".into(),
            ));
        }
        let key = VerifyingKey::from_bytes(&trust.public_key)
            .map_err(|_| AnchorError("invalid trust key".into()))?;
        if key.is_weak() {
            return Err(AnchorError("weak trust key".into()));
        }
        key.verify_strict(&payload, &signature)
            .map_err(|_| AnchorError("checkpoint signature rejected".into()))
    }

    fn verify_timestamp(&self, trust: &CheckpointTrust) -> Result<(), AnchorError> {
        let Some(ref ts_trust) = trust.timestamp_authority else {
            return Ok(());
        };
        let require_cms = if cfg!(feature = "dev-insecure-anchors") {
            ts_trust.require_rfc3161_cms || !ts_trust.pinned_tsa_root_certs_der_hex.is_empty()
        } else {
            if !ts_trust.require_rfc3161_cms {
                return Err(AnchorError(
                    "FAIL_CLOSED: require_rfc3161_cms=false is rejected in production builds (requires dev-insecure-anchors feature)".into(),
                ));
            }
            true
        };
        if require_cms && ts_trust.pinned_tsa_root_certs_der_hex.is_empty() {
            return Err(AnchorError(
                "RFC 3161 CMS policy requires pinned TSA root X.509 certificates".into(),
            ));
        }
        if !require_cms
            && (ts_trust.trusted_authorities.is_empty()
                || ts_trust.trusted_authorities.len() > MAX_AUTHORITIES)
        {
            return Err(AnchorError("invalid timestamp authority trust set".into()));
        }
        let Some(ref proof) = self.timestamp_proof else {
            if ts_trust.required {
                return Err(AnchorError(
                    "required external timestamp proof missing".into(),
                ));
            }
            return Ok(());
        };

        let check_authority_key = |id: &str| -> Result<VerifyingKey, AnchorError> {
            let key_bytes = ts_trust
                .trusted_authorities
                .get(id)
                .ok_or_else(|| AnchorError("untrusted timestamp authority".into()))?;
            let key = VerifyingKey::from_bytes(key_bytes)
                .map_err(|_| AnchorError("invalid timestamp authority key".into()))?;
            if key.is_weak() {
                return Err(AnchorError("weak timestamp authority key".into()));
            }
            Ok(key)
        };

        let check_time_bounds = |external_ts: u64| -> Result<(), AnchorError> {
            if external_ts < trust.earliest_issued_at || external_ts > trust.latest_issued_at {
                return Err(AnchorError(
                    "external timestamp outside checkpoint trust window".into(),
                ));
            }
            if external_ts.abs_diff(self.issued_at) > ts_trust.max_skew_secs {
                return Err(AnchorError(
                    "external timestamp exceeds allowed clock skew".into(),
                ));
            }
            Ok(())
        };

        match proof {
            TimestampProof::WitnessCosignature {
                witness_id,
                timestamp,
                signature_hex,
            } => {
                if require_cms {
                    return Err(AnchorError(
                        "Ed25519 witness cosignature rejected when RFC 3161 CMS is required".into(),
                    ));
                }
                check_time_bounds(*timestamp)?;
                let key = check_authority_key(witness_id)?;
                let raw = hex::decode(signature_hex)
                    .map_err(|_| AnchorError("invalid witness signature hex".into()))?;
                let sig = Signature::from_slice(&raw)
                    .map_err(|_| AnchorError("invalid witness signature length".into()))?;
                key.verify_strict(&self.witness_signing_bytes(*timestamp), &sig)
                    .map_err(|_| AnchorError("witness cosignature rejected".into()))
            }
            #[cfg(feature = "dev-insecure-anchors")]
            TimestampProof::Rfc3161Token {
                tsa_id,
                token_der_hex,
                gen_time,
                message_imprint_hex,
                tsa_signature_hex,
            } => {
                #[cfg(not(test))]
                {
                    let _ = (
                        tsa_id,
                        token_der_hex,
                        gen_time,
                        message_imprint_hex,
                        tsa_signature_hex,
                    );
                    Err(AnchorError(
                        "Ed25519-only RFC 3161 token disabled in production builds".into(),
                    ))
                }
                #[cfg(test)]
                {
                    if require_cms {
                        return Err(AnchorError(
                            "Ed25519-only RFC 3161 token rejected when RFC 3161 CMS is required"
                                .into(),
                        ));
                    }
                    check_time_bounds(*gen_time)?;
                    let expected_imprint = self.timestamp_imprint();
                    if *message_imprint_hex != hex::encode(expected_imprint) {
                        return Err(AnchorError("RFC 3161 message_imprint_hex mismatch".into()));
                    }
                    let der = hex::decode(token_der_hex)
                        .map_err(|_| AnchorError("invalid RFC 3161 DER hex".into()))?;
                    verify_rfc3161_der(&der, &expected_imprint, *gen_time)?;
                    let key = check_authority_key(tsa_id)?;
                    let raw = hex::decode(tsa_signature_hex)
                        .map_err(|_| AnchorError("invalid TSA signature hex".into()))?;
                    let sig = Signature::from_slice(&raw)
                        .map_err(|_| AnchorError("invalid TSA signature length".into()))?;
                    key.verify_strict(&Self::rfc3161_signing_bytes(&der), &sig)
                        .map_err(|_| AnchorError("RFC 3161 TSA signature rejected".into()))
                }
            }
            #[cfg(not(feature = "dev-insecure-anchors"))]
            TimestampProof::Rfc3161Token { .. } => Err(AnchorError(
                "FAIL_CLOSED: legacy Ed25519-only RFC 3161 DER fallback is disabled in production builds (requires dev-insecure-anchors feature)".into(),
            )),
            TimestampProof::Rfc3161CmsToken {
                tsa_id,
                token_der_hex,
                gen_time,
                message_imprint_hex,
            } => {
                if tsa_id.trim().is_empty() {
                    return Err(AnchorError("RFC 3161 CMS tsa_id must not be empty".into()));
                }
                check_time_bounds(*gen_time)?;
                let expected_imprint = self.timestamp_imprint();
                if *message_imprint_hex != hex::encode(expected_imprint) {
                    return Err(AnchorError("RFC 3161 message_imprint_hex mismatch".into()));
                }
                let token_der = hex::decode(token_der_hex)
                    .map_err(|_| AnchorError("invalid RFC 3161 CMS DER hex".into()))?;
                let mut pinned_roots =
                    Vec::with_capacity(ts_trust.pinned_tsa_root_certs_der_hex.len());
                for root_hex in &ts_trust.pinned_tsa_root_certs_der_hex {
                    let der = hex::decode(root_hex)
                        .map_err(|_| AnchorError("invalid pinned TSA root cert DER hex".into()))?;
                    pinned_roots.push(der);
                }
                let verified =
                    verify_rfc3161_cms_token(&token_der, &expected_imprint, &pinned_roots)
                        .map_err(AnchorError)?;
                if verified.gen_time != *gen_time {
                    return Err(AnchorError(
                        "RFC 3161 CMS TSTInfo genTime does not match declared gen_time".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn verify(
        &self,
        binding: &CheckpointBinding,
        trust: &CheckpointTrust,
    ) -> Result<(), AnchorError> {
        if &self.binding() != binding {
            return Err(AnchorError(
                "signed checkpoint does not match stored binding".into(),
            ));
        }
        binding
            .validate()
            .map_err(|reason| AnchorError(format!("invalid checkpoint: {reason:?}")))?;

        if trust.log_id == [0; 32]
            || self.log_id != trust.log_id
            || trust.tenant_id != binding.tenant_id
            || trust.stream_id != binding.stream_id
            || trust.minimum_leaf_count == 0
            || trust.minimum_leaf_count > trust.maximum_leaf_count
            || binding.leaf_count < trust.minimum_leaf_count
            || binding.leaf_count > trust.maximum_leaf_count
            || trust.earliest_issued_at > trust.latest_issued_at
            || self.issued_at < trust.earliest_issued_at
            || self.issued_at > trust.latest_issued_at
            || binding.root == arkhe_core::Digest32::ZERO
            || binding.covered_up_to == arkhe_core::Digest32::ZERO
        {
            return Err(AnchorError(
                "checkpoint trust binding or bounds rejected".into(),
            ));
        }

        #[cfg(not(feature = "dev-insecure-anchors"))]
        {
            let has_witness_quorum = trust
                .witness_quorum
                .as_ref()
                .is_some_and(|q| !q.witness_public_keys.is_empty() && q.threshold >= 2);
            let has_pinned_x509_tsa = trust.timestamp_authority.as_ref().is_some_and(|tsa| {
                tsa.required
                    && tsa.require_rfc3161_cms
                    && !tsa.pinned_tsa_root_certs_der_hex.is_empty()
            });
            if !has_witness_quorum && !has_pinned_x509_tsa {
                return Err(AnchorError(
                    "FAIL_CLOSED: checkpoint trust requires non-empty witness_quorum (threshold >= 2) or pinned X.509 timestamp_authority"
                        .into(),
                ));
            }
        }

        self.verify_log_signature(trust)?;
        self.verify_timestamp(trust)?;

        let checkpoint_digest = self.checkpoint_digest();

        // Verify k-of-n external witness cosignatures using shared release_keyset threshold logic.
        if let Some(quorum) = &trust.witness_quorum {
            let mut delegates = Vec::with_capacity(self.witness_signatures.len());
            for vote in &self.witness_signatures {
                let raw_sig = hex::decode(&vote.signature_hex)
                    .map_err(|_| AnchorError("invalid witness signature hex".into()))?;
                let sig_bytes: [u8; 64] = raw_sig
                    .try_into()
                    .map_err(|_| AnchorError("invalid witness signature length".into()))?;
                delegates.push(DelegateSignature {
                    public_key: vote.public_key,
                    signature: sig_bytes,
                });
            }
            admit_with_domain(
                WITNESS_SIG_DOMAIN,
                &checkpoint_digest,
                &quorum.witness_public_keys,
                quorum.threshold,
                &delegates,
            )
            .map_err(|reason| AnchorError(format!("external witness quorum rejected: {reason}")))?;
        }

        // Verify external trusted timestamp proof if required by trust policy.
        if let Some(ts_trust) = &trust.timestamp_trust {
            if ts_trust.allowed_tsa_keys.is_empty() {
                return Err(AnchorError("empty allowed TSA keyset".into()));
            }
            let ts = self
                .external_timestamp
                .as_ref()
                .ok_or_else(|| AnchorError("missing external timestamp proof".into()))?;
            if ts.tsa_id.trim().is_empty()
                || ts.checkpoint_digest != checkpoint_digest
                || !ts_trust.allowed_tsa_keys.contains(&ts.tsa_public_key)
                || ts.timestamp_secs < trust.earliest_issued_at
                || ts.timestamp_secs > trust.latest_issued_at
                || ts.timestamp_secs.abs_diff(self.issued_at) > ts_trust.max_clock_skew_secs
            {
                return Err(AnchorError(
                    "external timestamp binding or clock skew rejected".into(),
                ));
            }
            let tsa_vk = VerifyingKey::from_bytes(&ts.tsa_public_key)
                .map_err(|_| AnchorError("invalid TSA public key".into()))?;
            if tsa_vk.is_weak() {
                return Err(AnchorError("weak TSA public key".into()));
            }
            let raw_ts_sig = hex::decode(&ts.signature_hex)
                .map_err(|_| AnchorError("invalid TSA signature hex".into()))?;
            let ts_sig = Signature::from_slice(&raw_ts_sig)
                .map_err(|_| AnchorError("invalid TSA signature length".into()))?;
            tsa_vk
                .verify_strict(&ts.signing_bytes(), &ts_sig)
                .map_err(|_| AnchorError("external timestamp signature rejected".into()))?;
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SignedCheckpointAnchor {
    trust: CheckpointTrust,
    checkpoint: SignedCheckpoint,
}

impl SignedCheckpointAnchor {
    pub fn new(trust: CheckpointTrust, checkpoint: SignedCheckpoint) -> Self {
        Self { trust, checkpoint }
    }

    pub fn checkpoint(&self) -> &SignedCheckpoint {
        &self.checkpoint
    }
}

#[async_trait]
impl CheckpointAnchor for SignedCheckpointAnchor {
    async fn verify(&self, checkpoint: &CheckpointBinding) -> Result<(), AnchorError> {
        self.checkpoint.verify(checkpoint, &self.trust)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::Digest32;
    use arkhe_sql::mmr::profile::{mmr_size, PROFILE_DIGEST_HEX};
    use ed25519_dalek::{Signer, SigningKey};

    fn digest(hex: &str) -> Digest32 {
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        Digest32(bytes)
    }

    fn leaf(value: u8) -> Digest32 {
        let mut bytes = [0u8; 32];
        bytes[31] = value;
        Digest32(bytes)
    }

    fn binding() -> CheckpointBinding {
        CheckpointBinding {
            tenant_id: "tenant-a".into(),
            stream_id: "wormgraph".into(),
            leaf_count: 7,
            mmr_size: mmr_size(7),
            root: digest("5b72738d4f0581752327a48be16dae227da624f7e0316b39f512f1f787fbdb64"),
            peaks: vec![
                digest("ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94"),
                digest("3e405514d5bd48d670e457b92c484d3f6089cb692472e9c2ffc6a68415ba1543"),
                digest("fbb0dc973121b4536952de0370b3dfd5cc1eb45c432d8b7c33e8142cc9fb91ed"),
            ],
            profile_digest: digest(PROFILE_DIGEST_HEX),
            covered_up_to: leaf(7),
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn default_witnesses() -> [SigningKey; 3] {
        [
            SigningKey::from_bytes(&[61u8; 32]),
            SigningKey::from_bytes(&[62u8; 32]),
            SigningKey::from_bytes(&[63u8; 32]),
        ]
    }

    fn trust() -> CheckpointTrust {
        let [w1, w2, w3] = default_witnesses();
        CheckpointTrust {
            log_id: [9u8; 32],
            public_key: key().verifying_key().to_bytes(),
            tenant_id: "tenant-a".into(),
            stream_id: "wormgraph".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 1000,
            earliest_issued_at: 1_000,
            latest_issued_at: 2_000,
            rotated_keys: vec![],
            witness_quorum: Some(WitnessQuorumTrust {
                witness_public_keys: vec![
                    w1.verifying_key().to_bytes(),
                    w2.verifying_key().to_bytes(),
                    w3.verifying_key().to_bytes(),
                ],
                threshold: 2,
            }),
            timestamp_trust: None,
            timestamp_authority: None,
        }
    }

    fn signed() -> SignedCheckpoint {
        let [w1, w2, _] = default_witnesses();
        let mut checkpoint =
            SignedCheckpoint::from_binding(&binding(), [9u8; 32], 1_500, String::new());
        let signature = key().sign(&checkpoint.signing_bytes());
        checkpoint.signature_hex = hex::encode(signature.to_bytes());
        checkpoint.witness_signatures =
            vec![checkpoint.sign_witness(&w1), checkpoint.sign_witness(&w2)];
        checkpoint
    }

    #[test]
    fn signed_checkpoint_accepts_exact_binding() {
        assert!(signed().verify(&binding(), &trust()).is_ok());
    }

    #[test]
    fn signed_checkpoint_rejects_tampered_root() {
        let mut checkpoint = signed();
        checkpoint.root[0] ^= 1;
        assert!(checkpoint.verify(&binding(), &trust()).is_err());
    }

    #[test]
    fn signed_checkpoint_rejects_wrong_tenant() {
        let mut trust = trust();
        trust.tenant_id = "tenant-b".into();
        assert!(signed().verify(&binding(), &trust).is_err());
    }

    #[test]
    fn signed_checkpoint_rejects_bad_signature() {
        let mut checkpoint = signed();
        checkpoint.signature_hex = "00".repeat(64);
        assert!(checkpoint.verify(&binding(), &trust()).is_err());
    }

    #[test]
    fn signed_checkpoint_rejects_stale_checkpoint() {
        let mut checkpoint = signed();
        checkpoint.issued_at = 999;
        assert!(checkpoint.verify(&binding(), &trust()).is_err());
    }

    #[cfg(feature = "dev-insecure-anchors")]
    #[test]
    fn rfc3161_timestamp_token_verifies_and_rejects_tampering() {
        let tsa_key = SigningKey::from_bytes(&[88u8; 32]);
        let mut checkpoint = signed();
        let imprint = checkpoint.timestamp_imprint();
        let gen_time = 1_505;
        let der = build_rfc3161_tst_info_der(&imprint, 42, gen_time);
        let tsa_sig = tsa_key.sign(&SignedCheckpoint::rfc3161_signing_bytes(&der));
        checkpoint.timestamp_proof = Some(TimestampProof::Rfc3161Token {
            tsa_id: "tsa-prod-1".into(),
            token_der_hex: hex::encode(&der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
            tsa_signature_hex: hex::encode(tsa_sig.to_bytes()),
        });

        let mut t = trust();
        t.timestamp_authority = Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::from([(
                "tsa-prod-1".into(),
                tsa_key.verifying_key().to_bytes(),
            )]),
            pinned_tsa_root_certs_der_hex: vec![],
            max_skew_secs: 60,
            required: true,
            require_rfc3161_cms: false,
        });

        assert!(checkpoint.verify(&binding(), &t).is_ok());

        // Missing required timestamp is rejected.
        let mut missing = checkpoint.clone();
        missing.timestamp_proof = None;
        assert!(missing.verify(&binding(), &t).is_err());

        // Skew exceeding max_skew_secs is rejected.
        let mut skewed = checkpoint.clone();
        let bad_time = 1_700;
        let bad_der = build_rfc3161_tst_info_der(&imprint, 43, bad_time);
        let bad_sig = tsa_key.sign(&SignedCheckpoint::rfc3161_signing_bytes(&bad_der));
        skewed.timestamp_proof = Some(TimestampProof::Rfc3161Token {
            tsa_id: "tsa-prod-1".into(),
            token_der_hex: hex::encode(&bad_der),
            gen_time: bad_time,
            message_imprint_hex: hex::encode(imprint),
            tsa_signature_hex: hex::encode(bad_sig.to_bytes()),
        });
        assert!(skewed.verify(&binding(), &t).is_err());

        // Tampered DER is rejected.
        let mut tampered_der = der;
        tampered_der[4] ^= 0xff;
        let mut bad_cp = checkpoint;
        bad_cp.timestamp_proof = Some(TimestampProof::Rfc3161Token {
            tsa_id: "tsa-prod-1".into(),
            token_der_hex: hex::encode(&tampered_der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
            tsa_signature_hex: hex::encode(tsa_sig.to_bytes()),
        });
        assert!(bad_cp.verify(&binding(), &t).is_err());
    }

    #[cfg(feature = "dev-insecure-anchors")]
    #[test]
    fn witness_cosignature_verifies_and_rejects_untrusted_witness() {
        let witness_key = SigningKey::from_bytes(&[89u8; 32]);
        let mut checkpoint = signed();
        let witness_ts = 1_502;
        let sig = witness_key.sign(&checkpoint.witness_signing_bytes(witness_ts));
        checkpoint.timestamp_proof = Some(TimestampProof::WitnessCosignature {
            witness_id: "witness-eu-1".into(),
            timestamp: witness_ts,
            signature_hex: hex::encode(sig.to_bytes()),
        });
        let mut t = trust();
        t.timestamp_authority = Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::from([(
                "witness-eu-1".into(),
                witness_key.verifying_key().to_bytes(),
            )]),
            pinned_tsa_root_certs_der_hex: vec![],
            max_skew_secs: 30,
            required: true,
            require_rfc3161_cms: false,
        });
        assert!(checkpoint.verify(&binding(), &t).is_ok());

        // Wrong witness key rejected.
        t.timestamp_authority = Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::from([(
                "witness-eu-1".into(),
                SigningKey::from_bytes(&[90u8; 32])
                    .verifying_key()
                    .to_bytes(),
            )]),
            pinned_tsa_root_certs_der_hex: vec![],
            max_skew_secs: 30,
            required: true,
            require_rfc3161_cms: false,
        });
        assert!(checkpoint.verify(&binding(), &t).is_err());
    }

    #[test]
    fn rotated_log_keys_reject_expired_or_revoked_while_preserving_historical_window() {
        let old_key = SigningKey::from_bytes(&[71u8; 32]);
        let new_key = SigningKey::from_bytes(&[72u8; 32]);
        let mut t = trust();
        t.public_key = [0; 32];
        t.earliest_issued_at = 1_000;
        t.latest_issued_at = 3_000;
        t.rotated_keys = vec![
            TrustedKey {
                key_id: "log-v1".into(),
                public_key: old_key.verifying_key().to_bytes(),
                valid_from: 1_000,
                valid_until: 2_000,
                revoked_at: Some(1_800),
            },
            TrustedKey {
                key_id: "log-v2".into(),
                public_key: new_key.verifying_key().to_bytes(),
                valid_from: 1_750,
                valid_until: 3_000,
                revoked_at: None,
            },
        ];

        // Historical checkpoint signed by log-v1 BEFORE revocation (1500 < 1800) verifies.
        let [w1, w2, _] = default_witnesses();
        let mut historical =
            SignedCheckpoint::from_binding(&binding(), [9u8; 32], 1_500, String::new());
        historical.key_id = Some("log-v1".into());
        historical.signature_hex =
            hex::encode(old_key.sign(&historical.signing_bytes()).to_bytes());
        historical.witness_signatures =
            vec![historical.sign_witness(&w1), historical.sign_witness(&w2)];
        assert!(historical.verify(&binding(), &t).is_ok());

        // Checkpoint signed by log-v1 AT/AFTER revocation (1800 >= 1800) is rejected.
        let mut revoked_cp =
            SignedCheckpoint::from_binding(&binding(), [9u8; 32], 1_800, String::new());
        revoked_cp.key_id = Some("log-v1".into());
        revoked_cp.signature_hex =
            hex::encode(old_key.sign(&revoked_cp.signing_bytes()).to_bytes());
        revoked_cp.witness_signatures =
            vec![revoked_cp.sign_witness(&w1), revoked_cp.sign_witness(&w2)];
        assert!(revoked_cp.verify(&binding(), &t).is_err());

        // Checkpoint signed by log-v2 after rotation verifies.
        let mut rotated_cp =
            SignedCheckpoint::from_binding(&binding(), [9u8; 32], 2_200, String::new());
        rotated_cp.key_id = Some("log-v2".into());
        rotated_cp.signature_hex =
            hex::encode(new_key.sign(&rotated_cp.signing_bytes()).to_bytes());
        rotated_cp.witness_signatures =
            vec![rotated_cp.sign_witness(&w1), rotated_cp.sign_witness(&w2)];
        assert!(rotated_cp.verify(&binding(), &t).is_ok());
    }

    #[tokio::test]
    async fn signed_anchor_wraps_verified_checkpoint() {
        let anchor = SignedCheckpointAnchor::new(trust(), signed());
        assert!(anchor.verify(&binding()).await.is_ok());
    }

    #[test]
    fn signed_checkpoint_verifies_witness_quorum_and_external_timestamp() {
        let w1 = SigningKey::from_bytes(&[71u8; 32]);
        let w2 = SigningKey::from_bytes(&[72u8; 32]);
        let w3 = SigningKey::from_bytes(&[73u8; 32]);
        let tsa = SigningKey::from_bytes(&[74u8; 32]);

        let mut cp = signed();
        cp.witness_signatures = vec![cp.sign_witness(&w1), cp.sign_witness(&w2)];
        cp.external_timestamp =
            Some(cp.sign_timestamp("arkhe-tsa-1".into(), 1_505, [0x22u8; 32], &tsa));

        let mut t = trust();
        t.witness_quorum = Some(WitnessQuorumTrust {
            witness_public_keys: vec![
                w1.verifying_key().to_bytes(),
                w2.verifying_key().to_bytes(),
                w3.verifying_key().to_bytes(),
            ],
            threshold: 2,
        });
        t.timestamp_trust = Some(TimestampTrust {
            allowed_tsa_keys: vec![tsa.verifying_key().to_bytes()],
            max_clock_skew_secs: 30,
        });

        assert!(cp.verify(&binding(), &t).is_ok());

        // Fewer than k witnesses rejected.
        let mut short = cp.clone();
        short.witness_signatures.pop();
        assert!(short.verify(&binding(), &t).is_err());

        // Excessive clock skew rejected.
        let mut skewed = cp.clone();
        skewed.external_timestamp =
            Some(skewed.sign_timestamp("arkhe-tsa-1".into(), 1_600, [0x22u8; 32], &tsa));
        assert!(skewed.verify(&binding(), &t).is_err());

        // Missing external timestamp rejected when required.
        let mut no_ts = cp;
        no_ts.external_timestamp = None;
        assert!(no_ts.verify(&binding(), &t).is_err());
    }

    #[test]
    fn rfc3161_cms_token_verifies_against_pinned_x509_root_and_rejects_ed25519_when_required() {
        use arkhe_verify_core::rfc3161::{
            build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
        };

        let root_seed = [0x31u8; 32];
        let leaf_seed = [0x32u8; 32];
        let (root_der, leaf_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).unwrap();

        let mut cp = signed();
        let imprint = cp.timestamp_imprint();
        let gen_time = 1_505;
        let cms_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            100,
            gen_time,
            &leaf_seed,
            std::slice::from_ref(&leaf_der),
        )
        .unwrap();
        cp.timestamp_proof = Some(TimestampProof::Rfc3161CmsToken {
            tsa_id: "tsa-x509-prod".into(),
            token_der_hex: hex::encode(&cms_der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
        });

        let mut t = trust();
        t.timestamp_authority = Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_der)],
            max_skew_secs: 60,
            required: true,
            require_rfc3161_cms: true,
        });

        cp.verify(&binding(), &t)
            .expect("real RFC 3161 CMS TimeStampToken must verify against pinned X.509 root");

        // Ed25519-only Rfc3161Token is rejected when require_rfc3161_cms is true.
        let tsa_ed_key = SigningKey::from_bytes(&[88u8; 32]);
        let dev_der = build_rfc3161_tst_info_der(&imprint, 101, gen_time);
        let dev_sig = tsa_ed_key.sign(&SignedCheckpoint::rfc3161_signing_bytes(&dev_der));
        let mut dev_cp = cp.clone();
        dev_cp.timestamp_proof = Some(TimestampProof::Rfc3161Token {
            tsa_id: "tsa-dev".into(),
            token_der_hex: hex::encode(&dev_der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
            tsa_signature_hex: hex::encode(dev_sig.to_bytes()),
        });
        assert!(dev_cp.verify(&binding(), &t).is_err());

        // Untrusted X.509 root rejected.
        let (rogue_root, _) =
            build_p256_tsa_chain_from_seeds(&[0x91u8; 32], &[0x92u8; 32], 1_000, 3_000).unwrap();
        let mut bad_trust = t;
        bad_trust
            .timestamp_authority
            .as_mut()
            .unwrap()
            .pinned_tsa_root_certs_der_hex = vec![hex::encode(rogue_root)];
        assert!(cp.verify(&binding(), &bad_trust).is_err());
    }

    #[test]
    fn timestamp_authority_trust_defaults_require_rfc3161_cms_to_true() {
        let parsed: TimestampAuthorityTrust =
            serde_json::from_str(r#"{"max_skew_secs": 30}"#).expect("deserialize");
        assert!(parsed.required);
        assert!(parsed.require_rfc3161_cms);

        let tsa: TimestampAuthorityTrust = serde_json::from_value(json!({
            "pinned_tsa_root_certs_der_hex": ["30820100"],
            "max_skew_secs": 60
        }))
        .expect("deserialize TimestampAuthorityTrust");
        assert!(tsa.require_rfc3161_cms);
        assert!(tsa.required);
    }

    #[cfg(not(feature = "dev-insecure-anchors"))]
    #[test]
    fn production_rejects_issuer_only_trust_and_legacy_rfc3161_token() {
        let mut issuer_only_trust = trust();
        issuer_only_trust.witness_quorum = None;
        issuer_only_trust.timestamp_authority = None;
        let err = signed()
            .verify(&binding(), &issuer_only_trust)
            .expect_err("issuer-only trust must fail closed in production");
        assert!(err.0.contains("FAIL_CLOSED"), "unexpected error: {}", err.0);

        let mut single_witness_trust = trust();
        single_witness_trust.witness_quorum = Some(WitnessQuorumTrust {
            witness_public_keys: vec![default_witnesses()[0].verifying_key().to_bytes()],
            threshold: 1,
        });
        assert!(signed().verify(&binding(), &single_witness_trust).is_err());

        let tsa_key = SigningKey::from_bytes(&[88u8; 32]);
        let mut cp = signed();
        let imprint = cp.timestamp_imprint();
        let gen_time = 1_505;
        let der = build_rfc3161_tst_info_der(&imprint, 42, gen_time);
        let tsa_sig = tsa_key.sign(&SignedCheckpoint::rfc3161_signing_bytes(&der));
        cp.timestamp_proof = Some(TimestampProof::Rfc3161Token {
            tsa_id: "tsa-dev".into(),
            token_der_hex: hex::encode(&der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
            tsa_signature_hex: hex::encode(tsa_sig.to_bytes()),
        });
        let mut legacy_trust = trust();
        legacy_trust.timestamp_authority = Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::from([(
                "tsa-dev".into(),
                tsa_key.verifying_key().to_bytes(),
            )]),
            pinned_tsa_root_certs_der_hex: vec![],
            max_skew_secs: 60,
            required: true,
            require_rfc3161_cms: false,
        });
        let err = cp
            .verify(&binding(), &legacy_trust)
            .expect_err("legacy RFC 3161 DER fallback must fail closed in production");
        assert!(err.0.contains("FAIL_CLOSED"), "unexpected error: {}", err.0);
    }

    #[test]
    fn pinned_x509_tsa_alone_satisfies_checkpoint_trust_without_witness_quorum() {
        use arkhe_verify_core::rfc3161::{
            build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
        };

        let root_seed = [0x41u8; 32];
        let leaf_seed = [0x42u8; 32];
        let (root_der, leaf_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).unwrap();

        let mut cp = signed();
        cp.witness_signatures.clear();
        let imprint = cp.timestamp_imprint();
        let gen_time = 1_505;
        let cms_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            200,
            gen_time,
            &leaf_seed,
            std::slice::from_ref(&leaf_der),
        )
        .unwrap();
        cp.timestamp_proof = Some(TimestampProof::Rfc3161CmsToken {
            tsa_id: "tsa-x509-only".into(),
            token_der_hex: hex::encode(&cms_der),
            gen_time,
            message_imprint_hex: hex::encode(imprint),
        });

        let mut t = trust();
        t.witness_quorum = None;
        t.timestamp_authority = Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_der)],
            max_skew_secs: 60,
            required: true,
            require_rfc3161_cms: true,
        });

        cp.verify(&binding(), &t)
            .expect("pinned X.509 RFC 3161 CMS TSA satisfies CheckpointTrust");
    }
}
