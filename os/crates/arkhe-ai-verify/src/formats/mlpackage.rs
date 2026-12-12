use super::{Header, VerifyError};
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let p = path.as_ref();
    if !p.exists() {
        return Err(VerifyError::FileNotFound);
    }

    let manifest_path = p.join("Manifest.json");
    if !manifest_path.exists() && !p.is_file() {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "CoreML_MLPackage".to_string(),
        magic: b"MLPKG".to_vec(),
        metadata_bytes: 5,
    })
}
