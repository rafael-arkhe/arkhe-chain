//! Subsistema de leitura limitada de artefatos de release, verificação/assinatura
//! SPDX-2.3/SBOM e delegação offline Sigstore OIDC para o `arkhe-verify-cli`.

pub(crate) struct SigstoreVerifyOpts<'a> {
    pub(crate) bundle_path: &'a str,
    pub(crate) trusted_root_path: Option<&'a str>,
    pub(crate) policy_path: Option<&'a str>,
    pub(crate) cosign_verifier_path: Option<&'a str>,
}

pub(crate) fn bounded_release_read(path: &str, limit: usize) -> anyhow::Result<Vec<u8>> {
    super::bounded_release_read_impl(path, limit)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_verify_spdx(
    policy_bundle_path: &str,
    trust_store_path: &str,
    spdx_path: Option<&str>,
    artifact_path: Option<&str>,
    signatures_path: Option<&str>,
    sigstore_opts: Option<SigstoreVerifyOpts<'_>>,
    min_version: u64,
    now: Option<i64>,
    verify_bundle_only: bool,
    allow_unsigned_sbom: bool,
) -> anyhow::Result<serde_json::Value> {
    super::run_verify_spdx_impl(
        policy_bundle_path,
        trust_store_path,
        spdx_path,
        artifact_path,
        signatures_path,
        sigstore_opts,
        min_version,
        now,
        verify_bundle_only,
        allow_unsigned_sbom,
    )
}

pub(crate) fn run_sign_sbom(
    spdx_path: &str,
    artifact_path: &str,
    key_id: &str,
    signing_key_env: Option<&str>,
    signing_key_file: Option<&str>,
    out_path: Option<&str>,
) -> anyhow::Result<()> {
    super::run_sign_sbom_impl(
        spdx_path,
        artifact_path,
        key_id,
        signing_key_env,
        signing_key_file,
        out_path,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_sign_license_policy(
    key_id: &str,
    issuer: &str,
    sbom_issuer_key_id: &str,
    sbom_issuer_pubkey_hex: &str,
    version: u64,
    min_version: u64,
    issued_at: i64,
    expires_at: i64,
    signing_key_env: Option<&str>,
    signing_key_file: Option<&str>,
    out_bundle: &str,
    out_trust_store: Option<&str>,
) -> anyhow::Result<()> {
    super::run_sign_license_policy_impl(
        key_id,
        issuer,
        sbom_issuer_key_id,
        sbom_issuer_pubkey_hex,
        version,
        min_version,
        issued_at,
        expires_at,
        signing_key_env,
        signing_key_file,
        out_bundle,
        out_trust_store,
    )
}
