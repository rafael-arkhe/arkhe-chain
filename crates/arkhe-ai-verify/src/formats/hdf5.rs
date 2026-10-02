use super::{Header, VerifyError};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let mut file = File::open(path).map_err(|e| VerifyError::IoError(e.to_string()))?;
    let mut magic = [0u8; 8];
    let n = file
        .read(&mut magic)
        .map_err(|e| VerifyError::IoError(e.to_string()))?;
    if n < 8 {
        return Err(VerifyError::OutOfBounds);
    }

    // HDF5 magic is \x89HDF\r\n\x1a\n
    if &magic != b"\x89HDF\r\n\x1a\n" {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "HDF5".to_string(),
        magic: magic.to_vec(),
        metadata_bytes: 8,
    })
}
