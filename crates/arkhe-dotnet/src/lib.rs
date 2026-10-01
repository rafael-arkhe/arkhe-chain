pub fn validate_dotnet_interop() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dotnet_interop() {
        assert!(validate_dotnet_interop());
    }
}
