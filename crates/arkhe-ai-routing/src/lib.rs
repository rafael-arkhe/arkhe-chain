pub mod router;

#[cfg(test)]
mod tests {
    use super::router::*;

    #[test]
    fn test_router() {
        assert_eq!(
            DeterministicRouter::route("write code"),
            "code-review-agent"
        );
        assert_eq!(DeterministicRouter::route("hello"), "general-agent");
    }
}
