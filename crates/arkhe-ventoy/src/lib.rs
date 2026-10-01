pub fn ventoy_integration_status() -> &'static str {
    "experimental"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ventoy() {
        assert_eq!(ventoy_integration_status(), "experimental");
    }
}
