use super::{Header, VerifyError};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let mut file = File::open(path).map_err(|e| VerifyError::IoError(e.to_string()))?;
    let mut magic = [0u8; 4];
    let n = file
        .read(&mut magic)
        .map_err(|e| VerifyError::IoError(e.to_string()))?;

    if n < 4 {
        return Err(VerifyError::OutOfBounds);
    }

    // PyTorch / ZIP / Pickle archive magic
    if &magic != b"PK\x03\x04" && &magic != b"\x80\x02\x8a\x0a" {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "PyTorch_Lightning_Checkpoint".to_string(),
        magic: magic.to_vec(),
        metadata_bytes: 4,
    })
}
