use super::{Header, VerifyError};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let mut file = File::open(path).map_err(|e| VerifyError::IoError(e.to_string()))?;
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)
        .map_err(|e| VerifyError::IoError(e.to_string()))?;

    if buffer.len() < 4 {
        return Err(VerifyError::OutOfBounds);
    }

    // GraphDef protobuf begins with tag 0x0a (node field)
    if buffer[0] != 0x0a {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "TensorFlow_GraphDef".to_string(),
        magic: buffer[..4].to_vec(),
        metadata_bytes: buffer.len(),
    })
}
