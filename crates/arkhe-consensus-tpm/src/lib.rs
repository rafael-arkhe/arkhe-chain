pub mod tpm;

#[cfg(test)]
mod tests {
    use crate::tpm::Tpm2Context;

    #[test]
    fn test_tpm_pcr() {
        let ctx = Tpm2Context;
        use crate::tpm::PcrVerdict;
        assert_eq!(
            ctx.check_pcr(0, b"expected_hash", None),
            PcrVerdict::Unmeasured
        );
        assert!(!ctx.verify_pcr(0, b"expected_hash"));
        assert_eq!(
            ctx.check_pcr(0, b"expected_hash", Some(b"expected_hash")),
            PcrVerdict::Match
        );
        assert_eq!(
            ctx.check_pcr(0, b"expected_hash", Some(b"other")),
            PcrVerdict::Mismatch
        );
        assert_eq!(
            ctx.check_pcr(25, b"expected_hash", Some(b"expected_hash")),
            PcrVerdict::Rejected
        );
    }
}
