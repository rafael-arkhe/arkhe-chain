pub mod tpm;

#[cfg(test)]
mod tests {
    use crate::tpm::Tpm2Context;

    #[test]
    fn test_tpm_pcr() {
        let ctx = Tpm2Context;
        assert!(ctx.verify_pcr(0, b"expected_hash"));
        assert!(!ctx.verify_pcr(25, b"expected_hash"));
    }
}
