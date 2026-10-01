pub mod context;

#[cfg(test)]
mod tests {
    use super::context::*;

    #[test]
    fn test_context_frame() {
        let frame = ContextFrame {
            provenance: "user_session".into(),
            payload: "hello_context".into(),
        };
        assert_eq!(frame.provenance, "user_session");
        assert_eq!(frame.payload, "hello_context");
    }
}
