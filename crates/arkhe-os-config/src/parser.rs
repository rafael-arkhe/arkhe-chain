use arkhe_os_core::config::BuildConfig;
use arkhe_os_core::error::ArkheError;

pub fn parse_env() -> Result<BuildConfig, ArkheError> {
    let trust_anchor = std::env::var("ARKHE_TRUST_ANCHOR")
        .unwrap_or_else(|_| "arkhe:reference-node-2026".into());
    let disk_budget_bytes = std::env::var("ARKHE_DISK_BUDGET_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1073741824);

    Ok(BuildConfig {
        trust_anchor,
        disk_budget_bytes,
    })
}
