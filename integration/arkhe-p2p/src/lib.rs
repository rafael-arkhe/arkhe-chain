//! Bounded raw-blob acquisition, offline Bao verification, and P4 encrypted distributed storage
//! (client-side XChaCha20-Poly1305 AEAD, IPFS Kubo pinning, and Filecoin deal proof verification).
//! E02 frozen manifest profiles remain untouched.
pub mod discovery;
pub mod hashtree;
pub mod ipfs;
pub mod p4_aead;
pub mod p4_storage;
pub mod transport;
pub mod verify;

use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration or locator")]
    InvalidInput,
    #[error("byte limit exceeded")]
    TooLarge,
    #[error("SHA-256 mismatch")]
    Sha256Mismatch,
    #[error("BLAKE3 mismatch")]
    Blake3Mismatch,
    #[error("ciphertext BLAKE3 mismatch")]
    CiphertextBlake3Mismatch,
    #[error("plaintext BLAKE3 mismatch")]
    PlaintextBlake3Mismatch,
    #[error("AEAD encryption failed")]
    AeadEncryptionFailed,
    #[error("AEAD authentication failed")]
    AeadAuthenticationFailed,
    #[error("IPFS Kubo pinning failed: {0}")]
    IpfsPinningFailed(String),
    #[error("FAIL_CLOSED: Filecoin verifier not configured (Phase 4B Lotus/Boost pending)")]
    FilecoinVerifierNotConfigured,
    #[error("FAIL_CLOSED: unverified Filecoin deal {deal_id}: {reason}")]
    UnverifiedFilecoinDeal {
        deal_id: String,
        reason: &'static str,
    },
    #[error("invalid, truncated, or non-framed Bao encoding")]
    BaoInvalid,
    #[error("invalid Hashtree data: {0}")]
    HashtreeInvalid(&'static str),
    /// No configured source returned the block: an observation, not absence.
    #[error("block unavailable from configured sources")]
    BlockUnavailable([u8; 32]),
    /// The verified directory has no such entry.
    #[error("path absent from the verified tree")]
    PathAbsent,
    #[error("deadline exceeded")]
    Timeout,
    #[error("HTTP status {0}")]
    HttpStatus(u16),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP: {0}")]
    Http(#[from] reqwest::Error),
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_bytes: usize,
    pub deadline: Duration,
}

impl Limits {
    pub fn validate(self) -> Result<Self, Error> {
        if self.max_bytes == 0 || self.max_bytes > 16 * 1024 * 1024 || self.deadline.is_zero() {
            return Err(Error::InvalidInput);
        }
        Ok(self)
    }
}

/// Only explicitly configured loopback test endpoints may use cleartext.
#[derive(Clone, Copy, Debug, Default)]
pub struct EndpointPolicy {
    pub allow_cleartext_loopback: bool,
}

impl EndpointPolicy {
    pub fn allows(self, url: &url::Url, websocket: bool) -> bool {
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
        if host_lower.is_empty() || arkhe_core::egress::is_metadata_hostname(&host_lower) {
            return false;
        }
        if !self.allow_cleartext_loopback
            && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
        {
            return false;
        }
        let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
        let parsed_ip = ip_candidate.parse::<std::net::IpAddr>().ok();
        if let Some(ip) = parsed_ip {
            if arkhe_core::egress::validate_outbound_ip(ip, self.allow_cleartext_loopback).is_err()
            {
                return false;
            }
        }
        let secure = if websocket { "wss" } else { "https" };
        let clear = if websocket { "ws" } else { "http" };
        url.scheme() == secure
            || (self.allow_cleartext_loopback
                && url.scheme() == clear
                && parsed_ip.is_some_and(arkhe_core::egress::is_loopback_ip))
    }
}
