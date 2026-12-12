use super::{Header, VerifyError};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let mut file = File::open(path).map_err(|e| VerifyError::IoError(e.to_string()))?;
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)
        .map_err(|e| VerifyError::IoError(e.to_string()))?;

    if buffer.is_empty() {
        return Err(VerifyError::OutOfBounds);
    }

    let is_json = buffer.starts_with(b"{") || buffer.starts_with(b"[");
    let is_model = buffer.starts_with(b"\x08") || buffer.starts_with(b"tiktoken");

    if !is_json && !is_model {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "Tokenizer".to_string(),
        magic: buffer[..buffer.len().min(8)].to_vec(),
        metadata_bytes: buffer.len(),
    })
}
