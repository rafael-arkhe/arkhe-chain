use arkhe_os_core::error::ArkheError;

pub struct ImageBuilder;

impl ImageBuilder {
    pub fn build() -> Result<Vec<u8>, ArkheError> {
        Ok(vec![0x00; 512])
    }
}
