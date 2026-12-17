use crate::error::CoreCompatError;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct Digest32(pub [u8; 32]);

impl Digest32 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self, CoreCompatError> {
        if slice.len() != 32 {
            return Err(CoreCompatError::InvalidDigestLength(slice.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    /// Computes an **unkeyed** BLAKE3 digest over the direct concatenation `domain || payload`.
    ///
    /// # Distinction from `hash_domain` (`compat-l4`)
    /// This method uses `blake3::Hasher::new()` with raw concatenation (`domain || payload`)
    /// as required by canonical AKG-CBOR-v1 kernel objects (e.g. `WorkIntent`, `WorkerExecutionRecord`).
    ///
    /// It is **not** interchangeable with `arkhe_core::hash_domain(domain, data)` (enabled by the
    /// `compat-l4` feature), which uses **keyed** BLAKE3 (`blake3::Hasher::new_keyed`) with a
    /// derived 32-byte key `BLAKE3(b"ARKHE:DOMAIN_KEY:v1:" || domain.as_bytes())`.
    /// Always use `Digest32::blake3` for kernel objects and `hash_domain` only for L4 governance
    /// compatibility domains.
    pub fn blake3(domain: &[u8], payload: &[u8]) -> Self {
        #[cfg(not(kani))]
        {
            let mut h = blake3::Hasher::new();
            h.update(domain);
            h.update(payload);
            Self(*h.finalize().as_bytes())
        }
        #[cfg(kani)]
        {
            let mut h = KaniHasher::new(domain);
            h.update(payload);
            h.finalize()
        }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn from_hex(s: &str) -> Result<Self, CoreCompatError> {
        let bytes = decode_hex_bytes(s)?;
        if bytes.len() != 32 {
            return Err(CoreCompatError::InvalidDigestLength(bytes.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Lightweight deterministic 32-byte digest model for Kani/CBMC:
/// avoids `blake3`'s x86_64 `cpuid` inline asm and fat-pointer slice arrays
/// while remaining sensitive to domain, length, and boundary bytes.
#[cfg(kani)]
pub struct KaniHasher(u64);

#[cfg(kani)]
impl KaniHasher {
    #[inline(always)]
    pub fn new(domain: &[u8]) -> Self {
        let mut h = Self(0x6a09e667bb67ae85);
        h.update(domain);
        h
    }

    #[inline(always)]
    pub fn update(&mut self, data: &[u8]) {
        let len = data.len();
        let mut h = self.0.rotate_left(7) ^ (len as u64);
        if len > 0 {
            h = h.rotate_left(5) ^ (data[0] as u64);
            h = h.rotate_left(5) ^ (data[len - 1] as u64);
        }
        self.0 = h;
    }

    #[inline(always)]
    pub fn finalize(self) -> Digest32 {
        let b = self.0.to_le_bytes();
        Digest32([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[0], b[1], b[2], b[3], b[4], b[5],
            b[6], b[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[0], b[1], b[2], b[3],
            b[4], b[5], b[6], b[7],
        ])
    }
}

#[cfg(feature = "compat-l4")]
fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, CoreCompatError> {
    hex::decode(s).map_err(|e| CoreCompatError::HexDecode(e.to_string()))
}

#[cfg(not(feature = "compat-l4"))]
fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, CoreCompatError> {
    let (chunks, remainder) = s.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(CoreCompatError::HexDecode("odd hex string length".into()));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_b, lo_b] in chunks {
        let hi = decode_nibble(hi_b)?;
        let lo = decode_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[cfg(not(feature = "compat-l4"))]
fn decode_nibble(b: u8) -> Result<u8, CoreCompatError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreCompatError::HexDecode(format!(
            "invalid hex character byte 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_as_bytes_and_hex_roundtrip() {
        let d = Digest32::blake3(b"AKG:TEST:v1\0", b"payload");
        assert_eq!(d.as_bytes(), &d.0);
        let hex_lower = d.to_hex();
        assert_eq!(hex_lower.len(), 64);
        assert_eq!(Digest32::from_hex(&hex_lower).unwrap(), d);
        assert_eq!(Digest32::from_hex(&hex_lower.to_uppercase()).unwrap(), d);
        assert_eq!(format!("{d}"), hex_lower);
    }

    #[test]
    fn digest_from_hex_rejects_invalid_inputs() {
        assert!(matches!(
            Digest32::from_hex("abcd"),
            Err(CoreCompatError::InvalidDigestLength(2))
        ));
        assert!(matches!(
            Digest32::from_hex("abc"),
            Err(CoreCompatError::HexDecode(_))
        ));
        assert!(matches!(
            Digest32::from_hex(&"zz".repeat(32)),
            Err(CoreCompatError::HexDecode(_))
        ));
    }
}
