pub mod builder;

#[cfg(test)]
mod tests {
    use super::builder::*;

    #[test]
    fn test_iso_builder() {
        let iso = IsoBuilder::build().unwrap();
        assert_eq!(&iso[0..4], &[0x7f, b'I', b'S', b'O']);
    }
}
