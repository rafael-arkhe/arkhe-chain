pub mod builder;

#[cfg(test)]
mod tests {
    use super::builder::*;

    #[test]
    fn test_iso_builder() {
        let iso = IsoBuilder::build().unwrap();
        assert_eq!(&iso[0x8000..0x8006], &[1, b'C', b'D', b'0', b'0', b'1']);
        assert_eq!(iso[17 * 2048], 0xFF);
        assert_eq!(&iso[17 * 2048 + 1..17 * 2048 + 6], b"CD001");
    }
}
