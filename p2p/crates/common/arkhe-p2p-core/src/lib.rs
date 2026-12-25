pub mod canonical;

pub use arkhe_core::{
    from_canonical_cbor, hash_blake3, hash_domain, to_canonical_cbor, CoreCompatError as CoreError,
    Digest32,
};
pub use canonical::{from_strict_json_slice, CanonicalError};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_digest_and_hashing() {
        let data = b"hello arkhe p2p";
        let d = hash_blake3(data);
        assert_ne!(d, Digest32::ZERO);
        let hex = d.to_hex();
        let parsed = Digest32::from_hex(&hex).unwrap();
        assert_eq!(d, parsed);
    }

    #[test]
    fn test_cbor_roundtrip() {
        let d = hash_blake3(b"test");
        let bytes = to_canonical_cbor(&d).unwrap();
        let back: Digest32 = from_canonical_cbor(&bytes).unwrap();
        assert_eq!(d, back);
    }
}
