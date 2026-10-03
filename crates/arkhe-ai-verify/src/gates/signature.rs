// Verificação Sigstore bundle v0.3
use std::process::Command;

pub fn verify_signature(
    bundle_path: &str,
    file_path: &str,
    cert_identity: &str,
    cert_oidc_issuer: &str,
) -> Result<(), String> {
    // using cosign as subprocess for speed
    let output = Command::new("cosign")
        .arg("verify-blob")
        .arg("--bundle")
        .arg(bundle_path)
        .arg("--certificate-identity")
        .arg(cert_identity)
        .arg("--certificate-oidc-issuer")
        .arg(cert_oidc_issuer)
        .arg(file_path)
        .output()
        .map_err(|e| format!("Failed to execute cosign: {}", e))?;

    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "Signature verification failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}
