pub mod config;
pub mod error;
pub mod formats;
pub mod status;
pub mod types;

#[cfg(test)]
mod tests {
    use crate::config::BuildConfig;
    use crate::error::ArkheError;
    use crate::types::{ArkheHash, GateResult};

    #[test]
    fn test_arkhe_hash() {
        let hash1 = ArkheHash::from_bytes(b"hello");
        let hash2 = ArkheHash::from_bytes(b"hello");
        let hash3 = ArkheHash::from_bytes(b"world");
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_gate_result() {
        let pass = GateResult::Pass;
        let fail = GateResult::Fail("error".into());
        assert_eq!(pass, GateResult::Pass);
        assert_ne!(pass, fail);
    }

    #[test]
    fn test_build_config() {
        let cfg = BuildConfig {
            trust_anchor: "arkhe:root".into(),
            disk_budget_bytes: 1024,
        };
        assert!(cfg.validate().is_ok());

        let invalid_cfg = BuildConfig {
            trust_anchor: "".into(),
            disk_budget_bytes: 0,
        };
        assert!(invalid_cfg.validate().is_err());
    }

    #[test]
    fn test_arkhe_error() {
        let err = ArkheError::VerificationFailed("test".into());
        assert!(err.to_string().contains("Verification failed: test"));
    }
}
