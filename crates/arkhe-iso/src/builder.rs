use arkhe_os_core::error::ArkheError;

pub struct IsoBuilder;

impl IsoBuilder {
    pub fn build() -> Result<Vec<u8>, ArkheError> {
        Ok(vec![0x7f, b'I', b'S', b'O'])
    }
}
