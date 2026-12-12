#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub format_name: String,
    pub magic: Vec<u8>,
    pub metadata_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    InvalidMagic,
    OutOfBounds,
    FileNotFound,
    UnsupportedFormat,
    IoError(String),
}

pub mod hdf5;
pub mod mlpackage;
pub mod pytorch_lightning;
pub mod tfgraph;
pub mod tokenizers;
