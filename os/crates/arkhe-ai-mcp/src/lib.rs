pub mod frame;
pub mod preamble;
pub mod rpc;
pub mod server;

#[cfg(test)]
mod tests {
    use super::frame::*;
    use super::preamble::*;

    #[test]
    fn test_mcp_frame_and_preamble() {
        let frame = McpFrame {
            payload: vec![1, 2, 3, 4],
        };
        let encoded = frame.encode();
        assert!(validate_preamble(&encoded));
    }
}
