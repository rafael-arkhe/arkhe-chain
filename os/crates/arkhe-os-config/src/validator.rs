use arkhe_os_core::config::BuildConfig;
use arkhe_os_core::error::ArkheError;

pub fn validate_config(cfg: &BuildConfig) -> Result<(), ArkheError> {
    cfg.validate()
}
