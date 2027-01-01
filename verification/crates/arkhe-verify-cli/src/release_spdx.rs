//! Subsistema de leitura limitada de artefatos de release, verificação/assinatura
//! SPDX-2.3/SBOM e delegação offline Sigstore OIDC para o `arkhe-verify-cli`.

use anyhow::Context;

pub(crate) fn bounded_release_read(path: &str, limit: usize) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("open {path}"))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= limit, "release input exceeds limit");
    Ok(bytes)
}

fn load_signing_key(
    signing_key_env: Option<&str>,
    signing_key_file: Option<&str>,
) -> anyhow::Result<ed25519_dalek::SigningKey> {
    let hex_seed = match (signing_key_env, signing_key_file) {
        (Some(var), None) => {
            std::env::var(var).with_context(|| format!("environment variable {var} is not set"))?
        }
        (None, Some(path)) => {
            let bytes = bounded_release_read(path, 1024)?;
            String::from_utf8(bytes).context("signing key file is not valid UTF-8")?
        }
        (Some(_), Some(_)) => {
            anyhow::bail!("specify only one of --signing-key-env or --signing-key-file")
        }
        (None, None) => {
            anyhow::bail!("one of --signing-key-env or --signing-key-file is required")
        }
    };
    let seed: [u8; 32] = hex::decode(hex_seed.trim())
        .context("decode signing key hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signing seed must be 32 bytes (64 hex chars)"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

pub(crate) struct SigstoreVerifyOpts<'a> {
    pub(crate) bundle_path: &'a str,
    pub(crate) trusted_root_path: Option<&'a str>,
    pub(crate) policy_path: Option<&'a str>,
    pub(crate) cosign_verifier_path: Option<&'a str>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CliSigstorePolicyFile {
    certificate_identity: String,
    certificate_oidc_issuer: String,
    trusted_root_sha256: String,
    earliest_signing_time: i64,
    latest_signing_time: i64,
}

fn verify_sbom_sigstore_oidc(
    spdx_path: &str,
    spdx_bytes: &[u8],
    opts: SigstoreVerifyOpts<'_>,
    gov_pin: Option<&arkhe_core::formal_proof::SigstoreOidcPolicy>,
) -> anyhow::Result<serde_json::Value> {
    let trusted_root_path = opts
        .trusted_root_path
        .context("--trusted-root is required when --sigstore-bundle is set")?;
    let policy_path = opts
        .policy_path
        .context("--sigstore-policy is required when --sigstore-bundle is set")?;

    let root_bytes = bounded_release_read(trusted_root_path, 1024 * 1024)?;
    let root_sha256 = hex::encode(arkhe_verify_core::hash::sha256(&root_bytes));

    let policy_bytes = bounded_release_read(policy_path, 16 * 1024)?;
    let sig_policy: CliSigstorePolicyFile = serde_json::from_slice(&policy_bytes)
        .with_context(|| format!("parse Sigstore OIDC policy {policy_path}"))?;
    anyhow::ensure!(
        !sig_policy.certificate_identity.trim().is_empty()
            && !sig_policy.certificate_oidc_issuer.trim().is_empty(),
        "Sigstore policy must pin non-empty certificateIdentity and certificateOidcIssuer"
    );
    anyhow::ensure!(
        sig_policy.earliest_signing_time >= 0
            && sig_policy.latest_signing_time >= sig_policy.earliest_signing_time,
        "Sigstore policy has invalid signing time bounds"
    );
    anyhow::ensure!(
        sig_policy.trusted_root_sha256 == root_sha256,
        "trusted_root.json SHA-256 ({root_sha256}) does not match policy trustedRootSha256 ({})",
        sig_policy.trusted_root_sha256
    );

    if let Some(pin) = gov_pin {
        anyhow::ensure!(
            sig_policy.certificate_identity == pin.certificate_identity,
            "Sigstore policy certificateIdentity does not match governance-pinned identity"
        );
        anyhow::ensure!(
            sig_policy.certificate_oidc_issuer == pin.certificate_oidc_issuer,
            "Sigstore policy certificateOidcIssuer does not match governance-pinned issuer"
        );
        anyhow::ensure!(
            sig_policy.trusted_root_sha256 == pin.trusted_root_sha256,
            "Sigstore policy trustedRootSha256 does not match governance-pinned trusted root digest"
        );
    }

    let verifier_script = opts
        .cosign_verifier_path
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("ARKHE_COSIGN_VERIFIER").map(std::path::PathBuf::from))
        .unwrap_or_else(|| std::path::PathBuf::from("integrations/cosign/cli.mjs"));
    anyhow::ensure!(
        verifier_script.is_file(),
        "Sigstore offline verifier script not found at {}; pass --cosign-verifier or set ARKHE_COSIGN_VERIFIER",
        verifier_script.display()
    );

    let output = std::process::Command::new("node")
        .arg(&verifier_script)
        .arg("verify-blob")
        .arg(spdx_path)
        .arg("--bundle")
        .arg(opts.bundle_path)
        .arg("--trusted-root")
        .arg(trusted_root_path)
        .arg("--policy")
        .arg(policy_path)
        .output()
        .with_context(|| {
            format!(
                "invoke offline Sigstore verifier via node {}",
                verifier_script.display()
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "offline Sigstore OIDC verification failed (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        );
    }

    parse_and_validate_sigstore_report(&output.stdout, spdx_bytes, &sig_policy)
}

fn parse_and_validate_sigstore_report(
    stdout: &[u8],
    spdx_bytes: &[u8],
    sig_policy: &CliSigstorePolicyFile,
) -> anyhow::Result<serde_json::Value> {
    let report = arkhe_verify_core::parse_json_value_no_duplicate_keys(stdout)
        .context("parse JSON report from integrations/cosign/cli.mjs")?;
    let expected_spdx_sha256 = hex::encode(arkhe_verify_core::hash::sha256(spdx_bytes));
    anyhow::ensure!(
        report.get("valid").and_then(serde_json::Value::as_bool) == Some(true),
        "Sigstore verifier did not return valid=true"
    );
    anyhow::ensure!(
        report
            .get("artifact_sha256")
            .and_then(serde_json::Value::as_str)
            == Some(expected_spdx_sha256.as_str()),
        "Sigstore verifier report artifact_sha256 does not match SPDX file digest"
    );
    anyhow::ensure!(
        report
            .get("certificate_identity")
            .and_then(serde_json::Value::as_str)
            == Some(sig_policy.certificate_identity.as_str()),
        "Sigstore verifier certificate_identity mismatch"
    );
    anyhow::ensure!(
        report
            .get("certificate_oidc_issuer")
            .and_then(serde_json::Value::as_str)
            == Some(sig_policy.certificate_oidc_issuer.as_str()),
        "Sigstore verifier certificate_oidc_issuer mismatch"
    );
    Ok(report)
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
    use arkhe_core::formal_proof::{LicenseInput, SbomIssuerSignature};
    use arkhe_governance::{
        license_policy::{load_trust_store_from_json, load_verified_license_policy},
        policy_bundle::parse_signed_policy_bundle_json,
    };
    use arkhe_verify_core::license::{
        evaluate, evaluate_spdx_document, CHECKER, MAX_ARTIFACT_BYTES, MAX_SBOM_BYTES,
    };

    let now_ts = match now {
        Some(ts) => ts,
        None => i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        )
        .context("system clock overflow")?,
    };
    let bundle_bytes = bounded_release_read(policy_bundle_path, 512 * 1024)?;
    let bundle_json =
        std::str::from_utf8(&bundle_bytes).context("policy bundle file is not valid UTF-8")?;
    let bundle = parse_signed_policy_bundle_json(bundle_json)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("parse policy bundle {policy_bundle_path}"))?;
    let trust_bytes = bounded_release_read(trust_store_path, 65_536)?;
    let trust_json =
        std::str::from_utf8(&trust_bytes).context("trust store file is not valid UTF-8")?;
    let trust_store = load_trust_store_from_json(trust_json).map_err(anyhow::Error::new)?;
    let (binding, policy) =
        load_verified_license_policy(&bundle, &trust_store, min_version, now_ts)
            .map_err(anyhow::Error::new)?;

    if verify_bundle_only {
        return Ok(serde_json::json!({
            "status": "bundle_verified",
            "checker": CHECKER,
            "policy_id": binding.policy_id,
            "policy_version": binding.version,
            "policy_digest": hex::encode(binding.policy_digest.0),
            "require_zk": policy.require_zk,
            "require_tee": policy.require_tee,
            "trusted_sbom_issuer_count": policy.trusted_sbom_issuers.len(),
            "sbom_issuer_threshold": policy.sbom_issuer_threshold,
            "has_sigstore_oidc_policy": policy.sigstore_oidc_policy.is_some(),
        }));
    }

    let spdx_path = spdx_path.context("--spdx is required unless --verify-bundle-only is set")?;
    let artifact_path =
        artifact_path.context("--artifact is required unless --verify-bundle-only is set")?;

    let spdx_bytes = bounded_release_read(spdx_path, MAX_SBOM_BYTES)?;
    let spdx_json =
        String::from_utf8(spdx_bytes.clone()).context("SPDX SBOM is not valid UTF-8")?;
    let artifact = bounded_release_read(artifact_path, MAX_ARTIFACT_BYTES)?;

    let sbom_signatures: Vec<SbomIssuerSignature> = match signatures_path {
        Some(path) => {
            let sig_bytes = bounded_release_read(path, 65_536)?;
            serde_json::from_slice(&sig_bytes)
                .with_context(|| format!("parse SBOM signatures {path}"))?
        }
        None => Vec::new(),
    };

    let input = LicenseInput {
        spdx_json,
        artifact,
        sbom_signatures,
    };

    let (output, origin_mode, sigstore_report) = if let Some(opts) = sigstore_opts {
        let report = verify_sbom_sigstore_oidc(
            spdx_path,
            &spdx_bytes,
            opts,
            policy.sigstore_oidc_policy.as_ref(),
        )?;
        let out =
            evaluate_spdx_document(&input, &policy.obligations, &policy.permitted_obligations)
                .map_err(anyhow::Error::msg)?;
        (out, "sigstore-oidc", Some(report))
    } else if allow_unsigned_sbom && input.sbom_signatures.is_empty() {
        let out =
            evaluate_spdx_document(&input, &policy.obligations, &policy.permitted_obligations)
                .map_err(anyhow::Error::msg)?;
        (out, "unsigned-bypass", None)
    } else {
        let out = evaluate(&input, &policy).map_err(anyhow::Error::msg)?;
        (out, "ed25519-issuer", None)
    };

    let mut result = serde_json::json!({
        "status": "verified",
        "checker": CHECKER,
        "sbom_origin_verification": origin_mode,
        "policy_id": binding.policy_id,
        "policy_version": binding.version,
        "policy_digest": hex::encode(binding.policy_digest.0),
        "compatible": output.compatible,
        "sbom_digest": hex::encode(output.sbom_digest.0),
        "artifact_digest": hex::encode(output.artifact_digest.0),
    });
    if let Some(report) = sigstore_report {
        result["sigstore"] = report;
    }
    Ok(result)
}

pub(crate) fn run_sign_sbom(
    spdx_path: &str,
    artifact_path: &str,
    key_id: &str,
    signing_key_env: Option<&str>,
    signing_key_file: Option<&str>,
    out_path: Option<&str>,
) -> anyhow::Result<()> {
    use arkhe_core::formal_proof::{LicenseInput, SbomIssuerSignature};
    use arkhe_verify_core::license::{MAX_ARTIFACT_BYTES, MAX_SBOM_BYTES};
    use ed25519_dalek::Signer;

    anyhow::ensure!(!key_id.trim().is_empty(), "--key-id must not be empty");
    let signing_key = load_signing_key(signing_key_env, signing_key_file)?;
    let spdx_bytes = bounded_release_read(spdx_path, MAX_SBOM_BYTES)?;
    let spdx_json = String::from_utf8(spdx_bytes).context("SPDX SBOM is not valid UTF-8")?;
    let artifact = bounded_release_read(artifact_path, MAX_ARTIFACT_BYTES)?;
    let input = LicenseInput {
        spdx_json,
        artifact,
        sbom_signatures: vec![],
    };
    let sig = signing_key.sign(&input.sbom_origin_message());
    let signatures = vec![SbomIssuerSignature {
        key_id: key_id.to_string(),
        signature_hex: hex::encode(sig.to_bytes()),
    }];
    let rendered = serde_json::to_string_pretty(&signatures)?;
    if let Some(path) = out_path {
        if let Some(parent) = std::path::Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, format!("{rendered}\n")).with_context(|| format!("write {path}"))?;
    } else {
        println!("{rendered}");
    }
    Ok(())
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
    use arkhe_core::formal_proof::LicensePolicy;
    use arkhe_governance::license_policy::{adopted_obligation_table, sign_license_policy_bundle};
    use std::collections::BTreeMap;

    let gov_key = load_signing_key(signing_key_env, signing_key_file)?;
    let sbom_pubkey: [u8; 32] = hex::decode(sbom_issuer_pubkey_hex.trim())
        .context("decode --sbom-issuer-pubkey-hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("--sbom-issuer-pubkey-hex must be 32 bytes"))?;
    let (obligations, permitted_obligations) = adopted_obligation_table();
    let policy = LicensePolicy {
        version: 1,
        obligations,
        permitted_obligations,
        require_zk: false,
        zk_config: None,
        require_tee: false,
        tee_config: None,
        trusted_sbom_issuers: BTreeMap::from([(sbom_issuer_key_id.to_string(), sbom_pubkey)]),
        sbom_issuer_threshold: 1,
        sigstore_oidc_policy: None,
    };
    let bundle = sign_license_policy_bundle(
        &policy,
        version,
        min_version,
        issuer,
        key_id,
        issued_at,
        expires_at,
        &gov_key,
    )
    .map_err(|err| anyhow::anyhow!("{err}"))?;
    if let Some(parent) = std::path::Path::new(out_bundle).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(
        out_bundle,
        format!("{}\n", serde_json::to_string_pretty(&bundle)?),
    )
    .with_context(|| format!("write {out_bundle}"))?;

    if let Some(ts_path) = out_trust_store {
        let ts = serde_json::json!({
            key_id: hex::encode(gov_key.verifying_key().to_bytes()),
        });
        if let Some(parent) = std::path::Path::new(ts_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(ts_path, format!("{}\n", serde_json::to_string_pretty(&ts)?))
            .with_context(|| format!("write {ts_path}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> CliSigstorePolicyFile {
        CliSigstorePolicyFile {
            certificate_identity: "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/release.yml@refs/tags/v1.0.0".to_string(),
            certificate_oidc_issuer: "https://token.actions.githubusercontent.com".to_string(),
            trusted_root_sha256: "00".repeat(32),
            earliest_signing_time: 1_700_000_000,
            latest_signing_time: 1_900_000_000,
        }
    }

    #[test]
    fn sigstore_report_rejects_duplicate_keys_fail_closed() {
        let spdx_bytes = br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}"#;
        let expected_sha = hex::encode(arkhe_verify_core::hash::sha256(spdx_bytes));
        let policy = sample_policy();

        // Baseline válido passa na validação estrita.
        let valid_report = format!(
            r#"{{"valid":true,"artifact_sha256":"{expected_sha}","certificate_identity":"{}","certificate_oidc_issuer":"{}"}}"#,
            policy.certificate_identity, policy.certificate_oidc_issuer
        );
        let parsed =
            parse_and_validate_sigstore_report(valid_report.as_bytes(), spdx_bytes, &policy)
                .expect("relatório Sigstore válido deve ser aceito");
        assert_eq!(parsed["valid"], serde_json::json!(true));

        // Shadowing de `valid` com chave duplicada deve falhar de forma fail-closed.
        let dup_valid = format!(
            r#"{{"valid":false,"valid":true,"artifact_sha256":"{expected_sha}","certificate_identity":"{}","certificate_oidc_issuer":"{}"}}"#,
            policy.certificate_identity, policy.certificate_oidc_issuer
        );
        let err = parse_and_validate_sigstore_report(dup_valid.as_bytes(), spdx_bytes, &policy)
            .expect_err("chave duplicada em relatório Sigstore deve ser rejeitada");
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("duplicate JSON object key"),
            "esperava rejeição por chave duplicada em relatório Sigstore, obtido: {err_chain}"
        );

        // Chave duplicada em objeto aninhado também deve falhar de forma fail-closed.
        let dup_nested = format!(
            r#"{{"valid":true,"artifact_sha256":"{expected_sha}","certificate_identity":"{}","certificate_oidc_issuer":"{}","meta":{{"k":1,"k":2}}}}"#,
            policy.certificate_identity, policy.certificate_oidc_issuer
        );
        let err = parse_and_validate_sigstore_report(dup_nested.as_bytes(), spdx_bytes, &policy)
            .expect_err("chave duplicada aninhada em relatório Sigstore deve ser rejeitada");
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("duplicate JSON object key"),
            "esperava rejeição por chave duplicada aninhada em relatório Sigstore, obtido: {err_chain}"
        );
    }

    #[test]
    fn sigstore_report_parser_rejects_duplicate_valid_key() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-verify-sigstore-dup-key-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let spdx_bytes = br#"{"spdxVersion":"SPDX-2.3"}"#;
        let spdx_path = dir.join("sbom.spdx.json");
        std::fs::write(&spdx_path, spdx_bytes).unwrap();
        let spdx_sha = hex::encode(arkhe_verify_core::hash::sha256(spdx_bytes));

        let trusted_root_bytes = br#"{"mediaType":"test-root"}"#;
        let trusted_root_path = dir.join("trusted_root.json");
        std::fs::write(&trusted_root_path, trusted_root_bytes).unwrap();
        let root_sha = hex::encode(arkhe_verify_core::hash::sha256(trusted_root_bytes));

        let bundle_path = dir.join("sbom.spdx.json.sigstore.json");
        std::fs::write(&bundle_path, b"{}").unwrap();

        let identity = "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/arkhe-verify-release.yml@refs/heads/main";
        let issuer = "https://token.actions.githubusercontent.com";
        let policy_path = dir.join("sigstore-policy.json");
        std::fs::write(
            &policy_path,
            serde_json::json!({
                "certificateIdentity": identity,
                "certificateOidcIssuer": issuer,
                "trustedRootSha256": root_sha,
                "earliestSigningTime": 1_000,
                "latestSigningTime": 2_000
            })
            .to_string(),
        )
        .unwrap();

        // Baseline válido passa normalmente.
        let valid_verifier = dir.join("mock-cosign-valid.mjs");
        std::fs::write(
            &valid_verifier,
            format!(
                r#"process.stdout.write('{{"valid":true,"artifact_sha256":"{spdx_sha}","certificate_identity":"{identity}","certificate_oidc_issuer":"{issuer}"}}\n');"#
            ),
        )
        .unwrap();
        assert!(verify_sbom_sigstore_oidc(
            spdx_path.to_str().unwrap(),
            spdx_bytes,
            SigstoreVerifyOpts {
                bundle_path: bundle_path.to_str().unwrap(),
                trusted_root_path: Some(trusted_root_path.to_str().unwrap()),
                policy_path: Some(policy_path.to_str().unwrap()),
                cosign_verifier_path: Some(valid_verifier.to_str().unwrap()),
            },
            None,
        )
        .is_ok());

        // Chave "valid" duplicada ({"valid":false,"valid":true,...}) deve falhar fechado.
        let dup_verifier = dir.join("mock-cosign-dup.mjs");
        std::fs::write(
            &dup_verifier,
            format!(
                r#"process.stdout.write('{{"valid":false,"valid":true,"artifact_sha256":"{spdx_sha}","certificate_identity":"{identity}","certificate_oidc_issuer":"{issuer}"}}\n');"#
            ),
        )
        .unwrap();
        let err = verify_sbom_sigstore_oidc(
            spdx_path.to_str().unwrap(),
            spdx_bytes,
            SigstoreVerifyOpts {
                bundle_path: bundle_path.to_str().unwrap(),
                trusted_root_path: Some(trusted_root_path.to_str().unwrap()),
                policy_path: Some(policy_path.to_str().unwrap()),
                cosign_verifier_path: Some(dup_verifier.to_str().unwrap()),
            },
            None,
        )
        .expect_err("parser do relatório Sigstore deve rejeitar chave valid duplicada");
        assert!(
            format!("{err:#}").contains("duplicate JSON object key"),
            "esperava erro de chave duplicada no relatório Sigstore, obtido: {err:#}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_verify_spdx_rejects_duplicate_keys_and_unknown_fields_in_bundle_and_trust_store() {
        use arkhe_core::formal_proof::LicensePolicy;
        use arkhe_governance::license_policy::{
            adopted_obligation_table, sign_license_policy_bundle,
        };
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!(
            "arkhe-verify-spdx-strict-json-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let gov_key = SigningKey::from_bytes(&[51u8; 32]);
        let gov_key_alt = SigningKey::from_bytes(&[52u8; 32]);
        let sbom_key = SigningKey::from_bytes(&[53u8; 32]);
        let (obligations, permitted_obligations) = adopted_obligation_table();
        let policy = LicensePolicy {
            version: 1,
            obligations,
            permitted_obligations,
            require_zk: false,
            zk_config: None,
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::from([(
                "release-sbom-issuer-v1".into(),
                sbom_key.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        let bundle = sign_license_policy_bundle(
            &policy,
            2,
            1,
            "arkhe-governance",
            "gov-root-v1",
            1_000,
            2_000,
            &gov_key,
        )
        .unwrap();
        let valid_bundle_json = serde_json::to_string(&bundle).unwrap();
        let valid_trust_json = serde_json::json!({
            "gov-root-v1": hex::encode(gov_key.verifying_key().to_bytes()),
        })
        .to_string();

        let valid_bundle_path = dir.join("bundle-valid.json");
        let valid_trust_path = dir.join("trust-valid.json");
        std::fs::write(&valid_bundle_path, &valid_bundle_json).unwrap();
        std::fs::write(&valid_trust_path, &valid_trust_json).unwrap();

        // Baseline válido passa em --verify-bundle-only.
        let ok = run_verify_spdx(
            valid_bundle_path.to_str().unwrap(),
            valid_trust_path.to_str().unwrap(),
            None,
            None,
            None,
            None,
            1,
            Some(1_500),
            true,
            false,
        )
        .expect("bundle e trust store válidos devem ser aceitos");
        assert_eq!(ok["status"], serde_json::json!("bundle_verified"));

        // 1. Chave duplicada no SignedPolicyBundle deve falhar fechado.
        let dup_bundle_json =
            valid_bundle_json.replacen("\"version\":2", "\"version\":1,\"version\":2", 1);
        let dup_bundle_path = dir.join("bundle-dup.json");
        std::fs::write(&dup_bundle_path, &dup_bundle_json).unwrap();
        let err = run_verify_spdx(
            dup_bundle_path.to_str().unwrap(),
            valid_trust_path.to_str().unwrap(),
            None,
            None,
            None,
            None,
            1,
            Some(1_500),
            true,
            false,
        )
        .expect_err("SignedPolicyBundle com chave duplicada deve falhar fechado");
        assert!(
            format!("{err:#}").contains("duplicate JSON object key"),
            "erro inesperado: {err:#}"
        );

        // 2. Campo desconhecido no SignedPolicyBundle deve falhar fechado.
        let mut bundle_obj = serde_json::to_value(&bundle)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        bundle_obj.insert("injected_policy_override".into(), serde_json::json!(true));
        let unknown_bundle_path = dir.join("bundle-unknown.json");
        std::fs::write(
            &unknown_bundle_path,
            serde_json::to_string(&serde_json::Value::Object(bundle_obj)).unwrap(),
        )
        .unwrap();
        let err = run_verify_spdx(
            unknown_bundle_path.to_str().unwrap(),
            valid_trust_path.to_str().unwrap(),
            None,
            None,
            None,
            None,
            1,
            Some(1_500),
            true,
            false,
        )
        .expect_err("SignedPolicyBundle com campo desconhecido deve falhar fechado");
        assert!(
            format!("{err:#}").contains("unknown field"),
            "erro inesperado: {err:#}"
        );

        // 3. key_id duplicado no TrustStore deve falhar fechado.
        let dup_trust_json = format!(
            r#"{{"gov-root-v1":"{}","gov-root-v1":"{}"}}"#,
            hex::encode(gov_key_alt.verifying_key().to_bytes()),
            hex::encode(gov_key.verifying_key().to_bytes()),
        );
        let dup_trust_path = dir.join("trust-dup.json");
        std::fs::write(&dup_trust_path, &dup_trust_json).unwrap();
        let err = run_verify_spdx(
            valid_bundle_path.to_str().unwrap(),
            dup_trust_path.to_str().unwrap(),
            None,
            None,
            None,
            None,
            1,
            Some(1_500),
            true,
            false,
        )
        .expect_err("TrustStore com key_id duplicado deve falhar fechado");
        assert!(
            format!("{err:#}").contains("duplicate JSON object key"),
            "erro inesperado: {err:#}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_release_spdx_rejects_duplicate_bundle_keys() {
        use arkhe_core::formal_proof::LicensePolicy;
        use arkhe_governance::license_policy::{
            adopted_obligation_table, sign_license_policy_bundle,
        };
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!(
            "arkhe-verify-spdx-dup-bundle-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let gov_key = SigningKey::from_bytes(&[51u8; 32]);
        let sbom_key = SigningKey::from_bytes(&[52u8; 32]);
        let (obligations, permitted_obligations) = adopted_obligation_table();
        let policy = LicensePolicy {
            version: 1,
            obligations,
            permitted_obligations,
            require_zk: false,
            zk_config: None,
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::from([(
                "release-sbom-issuer-v1".into(),
                sbom_key.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        let bundle = sign_license_policy_bundle(
            &policy,
            1,
            1,
            "arkhe-governance",
            "gov-root-v1",
            1_000,
            2_000,
            &gov_key,
        )
        .unwrap();

        let trust_path = dir.join("trust.json");
        std::fs::write(
            &trust_path,
            serde_json::json!({
                "gov-root-v1": hex::encode(gov_key.verifying_key().to_bytes())
            })
            .to_string(),
        )
        .unwrap();

        // Injetar chave duplicada dentro de `payload.statements` (onde `serde_json::Value`
        // aceitaria last-key-wins sem o parser F0.1 `parse_json_value_no_duplicate_keys`).
        let canonical_json = serde_json::to_string(&bundle).unwrap();
        let dup_json = canonical_json.replacen(
            r#""require_zk":false"#,
            r#""require_zk":true,"require_zk":false"#,
            1,
        );
        assert_ne!(canonical_json, dup_json);
        let bundle_path = dir.join("bundle-dup.json");
        std::fs::write(&bundle_path, dup_json).unwrap();

        let err = run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            None,
            None,
            None,
            None,
            1,
            Some(1_500),
            true,
            false,
        )
        .expect_err("run_verify_spdx deve rejeitar chaves duplicadas no SignedPolicyBundle (F0.1)");
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("duplicate JSON object key"),
            "esperava rejeição por chave JSON duplicada no bundle, obtido: {err_chain}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
