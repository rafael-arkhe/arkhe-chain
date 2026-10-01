pub fn sandbox_run() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_run() {
        assert!(sandbox_run());
    }
}
