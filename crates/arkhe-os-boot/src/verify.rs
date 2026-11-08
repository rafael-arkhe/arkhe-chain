use arkhe_os_core::error::ArkheError;

pub fn verify_boot_environment() -> Result<(), ArkheError> {
    Err(ArkheError::VerificationFailed(
        "no measured UEFI boot chain".into(),
    ))
}
