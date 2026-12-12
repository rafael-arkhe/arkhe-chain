pub const MCP_MAGIC: &[u8; 4] = b"ARKH";
pub const MAX_PREAMBLE_SIZE: usize = 65536;

pub fn validate_preamble(header: &[u8]) -> bool {
    header.len() <= MAX_PREAMBLE_SIZE && header.starts_with(MCP_MAGIC)
}
