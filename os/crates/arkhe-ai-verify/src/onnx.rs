use arkhe_os_core::error::ArkheError;

pub fn verify_onnx_header(data: &[u8]) -> Result<(), ArkheError> {
    if !data.is_empty() {
        Ok(())
    } else {
        Err(ArkheError::VerificationFailed("Empty ONNX model".into()))
    }
}
