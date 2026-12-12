pub mod receipt;
pub mod stages;

#[cfg(test)]
mod tests {
    use super::stages::*;

    #[test]
    fn test_execute_8_stages() {
        let receipts = execute_8_stages(b"init").unwrap();
        assert_eq!(receipts.len(), 8);
        for (i, r) in receipts.iter().enumerate() {
            assert_eq!(r.stage_id, (i + 1) as u8);
        }
    }
}
