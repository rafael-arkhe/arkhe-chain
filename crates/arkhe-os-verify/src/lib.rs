pub mod attestation;
pub mod gates;
pub mod trust;
pub mod verify;

#[cfg(test)]
mod tests {
    use super::verify::*;
    use arkhe_os_core::types::GateResult;

    #[test]
    fn test_4_gates() {
        let valid_data = b"12345678";
        assert_eq!(verify_4_gates(valid_data), GateResult::Pass);

        let short_data = b"123";
        assert!(matches!(verify_4_gates(short_data), GateResult::Fail(_)));

        let empty_data = b"";
        assert!(matches!(verify_4_gates(empty_data), GateResult::Fail(_)));
    }
}
