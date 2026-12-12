pub mod builder;

#[cfg(test)]
mod tests {
    use super::builder::*;

    #[test]
    fn test_image_builder() {
        let img = ImageBuilder::build().unwrap();
        assert_eq!(img.len(), 512);
    }
}
