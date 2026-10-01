pub fn hubble_ml_proposal() -> &'static str {
    "proposal"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hubble_ml() {
        assert_eq!(hubble_ml_proposal(), "proposal");
    }
}
