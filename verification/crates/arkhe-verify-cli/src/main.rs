use anyhow::Context;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "arkhe-verify")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify an experimental release; local approval never starts execution.
    VerifyRelease {
        artifact: String,
        attestation: String,
        trust: String,
        #[arg(long)]
        approval: Option<String>,
        #[arg(long)]
        now: u64,
        #[arg(long, default_value_t = 0)]
        high_water: u64,
    },
    ReleasePolicyDigest {
        trust: String,
    },
    /// Verify a custody chain for one asset offline: signatures, links,
    /// custody hand-over and state continuity. Does not verify the asset itself.
    VerifyCustody {
        asset_id: String,
        chain: String,
    },
    /// Check an AbsenceRecord digest against its expectation and window offline.
    /// This does not re-derive that the window was silent.
    VerifyAbsence {
        expectation: String,
        window: u64,
        record_hash: String,
        #[arg(long)]
        now: u64,
    },
    /// Inspect the restricted binary GGUF profile; '-' reads a bounded stdin snapshot.
    /// This command computes digests and does not verify authenticity.
    InspectGguf {
        gguf_file: String,
    },
    Blake3 {
        hex: String,
    },
    VerifyGguf {
        json_file: String,
    },
    /// Verify the restricted Stage 10 binary GGUF laboratory profile offline.
    VerifyGgufArtifact {
        gguf_file: String,
        bundle_file: String,
        trust_file: String,
    },
    VerifyC2pa {
        json_file: String,
    },
    /// Verify a C2PA claim signature offline (supports both legacy Ed25519 and standard COSE_Sign1 + X.509).
    VerifyC2paSignature {
        envelope_file: String,
        trust_roots_file: String,
    },
    /// Verify an SPDX-2.3 SBOM and artifact against a governance-signed SignedPolicyBundle.
    VerifySpdx {
        /// Path to the SPDX-2.3 JSON SBOM file.
        #[arg(long, alias = "spdx")]
        sbom: String,
        /// Path to the artifact file bound by the SPDX root package SHA-256 checksum.
        #[arg(long)]
        artifact: String,
        /// Path to the governance-signed SignedPolicyBundle JSON file.
        #[arg(long)]
        policy_bundle: String,
        /// Path to the governance TrustStore JSON file.
        #[arg(long, alias = "trust")]
        trust_store: String,
        /// Optional path to a JSON array of SbomIssuerSignature entries.
        #[arg(long, alias = "signature")]
        signatures: Option<String>,
        /// Allow evaluating an unsigned SBOM against the verified governance-signed
        /// policy bundle (still enforces SignaturePolicy::Required on the policy bundle).
        #[arg(long, default_value_t = false)]
        allow_unsigned_sbom: bool,
        /// Unix timestamp (seconds) for checking the policy bundle validity window.
        #[arg(long)]
        now: Option<i64>,
        /// Minimum policy version floor (anti-rollback).
        #[arg(long, default_value_t = 1)]
        current_version: u64,
    },
    /// Manage the offline entitlement for paid kits.
    License {
        #[command(subcommand)]
        command: LicenseCommand,
    },
}

#[derive(Subcommand)]
enum LicenseCommand {
    /// Exchange a checkout license key for a signed offline entitlement (one network call).
    Activate {
        key: String,
        /// Issuer base URL; defaults to ARKHE_LICENSE_ISSUER.
        #[arg(long)]
        issuer: Option<String>,
        /// Instance label recorded by the checkout provider; defaults to the host name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Install an entitlement token file issued out of band (air-gapped hosts).
    Install { token_file: String },
    /// Verify the installed entitlement offline and print it.
    Status,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::ReleasePolicyDigest { trust } => {
            let trust = serde_json::from_slice(&bounded_release_read(&trust, 32768)?)?;
            println!(
                "{}",
                arkhe_verify_core::release::policy_digest(&trust).map_err(anyhow::Error::msg)?
            );
        }
        Command::VerifyAbsence {
            expectation,
            window,
            record_hash,
            now,
        } => {
            let spec: arkhe_verify_core::absence::ExpectationSpec =
                serde_json::from_slice(&bounded_release_read(&expectation, 32768)?)?;
            let verdict = arkhe_verify_core::absence::verify(&spec, window, &record_hash, now)
                .map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
        }
        Command::VerifyCustody { asset_id, chain } => {
            use arkhe_verify_core::custody::{verify_chain, SignedTransfer, MAX_CHAIN};
            let chain: Vec<SignedTransfer> =
                serde_json::from_slice(&bounded_release_read(&chain, MAX_CHAIN * 9000)?)?;
            let verdict = verify_chain(&asset_id, &chain).map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
        }
        Command::VerifyRelease {
            artifact,
            attestation,
            trust,
            approval,
            now,
            high_water,
        } => {
            use arkhe_verify_core::release::{verify, Envelope, Trust, MAX_ARTIFACT};
            let bytes = bounded_release_read(&artifact, MAX_ARTIFACT)?;
            let attestation: Envelope =
                serde_json::from_slice(&bounded_release_read(&attestation, 32768)?)?;
            let trust: Trust = serde_json::from_slice(&bounded_release_read(&trust, 32768)?)?;
            let approval: Option<Envelope> = approval
                .map(|p| -> anyhow::Result<_> {
                    Ok(serde_json::from_slice(&bounded_release_read(&p, 32768)?)?)
                })
                .transpose()?;
            let result = verify(
                &bytes,
                &attestation,
                &trust,
                approval.as_ref(),
                now,
                high_water,
            )
            .map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::InspectGguf { gguf_file } => {
            use arkhe_verify_core::gguf::supply_chain::{statement, MAX_ARTIFACT_BYTES};
            use std::io::Read;
            let reader: Box<dyn Read> = if gguf_file == "-" {
                Box::new(std::io::stdin())
            } else {
                Box::new(
                    std::fs::File::open(&gguf_file).with_context(|| format!("open {gguf_file}"))?,
                )
            };
            let mut bytes = Vec::new();
            reader
                .take(MAX_ARTIFACT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(bytes.len() <= MAX_ARTIFACT_BYTES, "GGUF exceeds size limit");
            println!(
                "{}",
                serde_json::to_string_pretty(&statement(&bytes, String::new())?)?
            );
        }
        Command::Blake3 { hex } => {
            let bytes = hex::decode(hex)?;
            println!(
                "{}",
                hex::encode(arkhe_verify_core::hash::blake3_256(&bytes))
            );
        }
        Command::VerifyGguf { json_file } => {
            let raw =
                std::fs::read_to_string(&json_file).with_context(|| format!("read {json_file}"))?;
            let v: serde_json::Value = serde_json::from_str(&raw)?;
            let cbor = arkhe_verify_core::gguf::canonical::canonicalize_metadata(&v)?;
            println!("{}", hex::encode(cbor));
        }
        Command::VerifyGgufArtifact {
            gguf_file,
            bundle_file,
            trust_file,
        } => {
            use arkhe_verify_core::gguf::supply_chain::{
                verify, Bundle, Trust, MAX_ARTIFACT_BYTES,
            };
            use std::io::Read;
            fn bounded_read(path: &str, limit: usize) -> anyhow::Result<Vec<u8>> {
                let mut bytes = Vec::new();
                std::fs::File::open(path)
                    .with_context(|| format!("open {path}"))?
                    .take(limit as u64 + 1)
                    .read_to_end(&mut bytes)?;
                anyhow::ensure!(bytes.len() <= limit, "input exceeds size limit: {path}");
                Ok(bytes)
            }
            let bytes = bounded_read(&gguf_file, MAX_ARTIFACT_BYTES)?;
            let bundle: Bundle = serde_json::from_slice(&bounded_read(&bundle_file, 1024 * 1024)?)?;
            let trust: Trust = serde_json::from_slice(&bounded_read(&trust_file, 16384)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&verify(&bytes, &bundle, &trust)?)?
            );
        }
        Command::VerifyC2pa { json_file } => {
            let raw =
                std::fs::read_to_string(&json_file).with_context(|| format!("read {json_file}"))?;
            let v: serde_json::Value = serde_json::from_str(&raw)?;
            let cbor = arkhe_verify_core::c2pa::claim::canonicalize_claim_v2(&v)?;
            println!("{}", hex::encode(cbor));
        }
        Command::VerifyC2paSignature {
            envelope_file,
            trust_roots_file,
        } => {
            use arkhe_verify_core::c2pa::signature::MAX_STANDARD_INPUT_BYTES;
            let envelope_bytes = bounded_release_read(&envelope_file, MAX_STANDARD_INPUT_BYTES)?;
            let roots_bytes = bounded_release_read(&trust_roots_file, MAX_STANDARD_INPUT_BYTES)?;
            let envelope_json =
                std::str::from_utf8(&envelope_bytes).context("C2PA envelope is not valid UTF-8")?;
            let roots_json = std::str::from_utf8(&roots_bytes)
                .context("C2PA trust roots file is not valid UTF-8")?;
            let verdict = arkhe_verify_core::c2pa::signature::verify(envelope_json, roots_json)?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
        }
        Command::VerifySpdx {
            sbom,
            artifact,
            policy_bundle,
            trust_store,
            signatures,
            allow_unsigned_sbom,
            now,
            current_version,
        } => {
            verify_spdx_command(
                &sbom,
                &artifact,
                &policy_bundle,
                &trust_store,
                signatures.as_deref(),
                allow_unsigned_sbom,
                now,
                current_version,
            )?;
        }
        Command::License { command } => license(command)?,
    }
    Ok(())
}

/// Issuer keys are fixed at build time (comma-separated hex) so a user cannot
/// trust a self-made key at run time.
fn trusted_issuers() -> anyhow::Result<Vec<[u8; 32]>> {
    option_env!("ARKHE_LICENSE_PUBKEYS")
        .unwrap_or("")
        .split(',')
        .filter(|k| !k.trim().is_empty())
        .map(|k| {
            hex::decode(k.trim())?
                .try_into()
                .map_err(|_| anyhow::anyhow!("issuer key must be 32 bytes"))
        })
        .collect()
}

fn license_path() -> anyhow::Result<std::path::PathBuf> {
    if let Some(p) = std::env::var_os("ARKHE_LICENSE_FILE") {
        return Ok(p.into());
    }
    let base = std::env::var_os("APPDATA")
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME"))
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::Path::new(&h).join(".config")))
        .context("no APPDATA, XDG_CONFIG_HOME or HOME to store the entitlement")?;
    Ok(base.join("arkhe").join("license.json"))
}

fn check_entitlement(raw: &[u8]) -> anyhow::Result<arkhe_verify_core::entitlement::Entitlement> {
    let trusted = trusted_issuers()?;
    anyhow::ensure!(
        !trusted.is_empty(),
        "this build has no trusted license issuer (ARKHE_LICENSE_PUBKEYS unset at build time)"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let allow_test = cfg!(debug_assertions) || option_env!("ARKHE_LICENSE_ALLOW_TEST").is_some();
    arkhe_verify_core::entitlement::verify(raw, &trusted, now, allow_test)
        .map_err(anyhow::Error::msg)
}

fn store_entitlement(raw: &[u8]) -> anyhow::Result<()> {
    let e = check_entitlement(raw)?;
    let path = license_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, raw).with_context(|| format!("write {}", path.display()))?;
    eprintln!(
        "installed {} {} entitlement at {}",
        e.product,
        e.tier,
        path.display()
    );
    println!("{}", serde_json::to_string_pretty(&e)?);
    Ok(())
}

fn license(command: LicenseCommand) -> anyhow::Result<()> {
    use arkhe_verify_core::entitlement::MAX_TOKEN;
    use std::io::Read;
    match command {
        LicenseCommand::Activate { key, issuer, name } => {
            let issuer = issuer
                .or_else(|| std::env::var("ARKHE_LICENSE_ISSUER").ok())
                .context("pass --issuer or set ARKHE_LICENSE_ISSUER")?;
            let name = name
                .or_else(|| std::env::var("COMPUTERNAME").ok())
                .or_else(|| std::env::var("HOSTNAME").ok())
                .unwrap_or_else(|| "arkhe-verify".into());
            let body = serde_json::json!({ "key": key.trim(), "instance_name": name });
            let url = format!("{}/v1/activate", issuer.trim_end_matches('/'));
            let response = match ureq::post(&url)
                .timeout(std::time::Duration::from_secs(30))
                .set("content-type", "application/json")
                .send_string(&body.to_string())
            {
                Ok(r) => r,
                Err(ureq::Error::Status(code, r)) => anyhow::bail!(
                    "activation refused ({code}): {}",
                    r.into_string().unwrap_or_default()
                ),
                Err(e) => return Err(anyhow::Error::new(e).context("contact license issuer")),
            };
            let mut raw = Vec::new();
            response
                .into_reader()
                .take(MAX_TOKEN as u64 + 1)
                .read_to_end(&mut raw)?;
            store_entitlement(&raw)?;
        }
        LicenseCommand::Install { token_file } => {
            store_entitlement(&bounded_release_read(&token_file, MAX_TOKEN)?)?;
        }
        LicenseCommand::Status => {
            let path = license_path()?;
            let raw = std::fs::read(&path).with_context(|| {
                format!(
                    "no entitlement at {}; run `license activate`",
                    path.display()
                )
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&check_entitlement(&raw)?)?
            );
        }
    }
    Ok(())
}

fn bounded_release_read(path: &str, limit: usize) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("open {path}"))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= limit, "release input exceeds limit");
    Ok(bytes)
}

#[derive(serde::Deserialize)]
struct TrustStoreFile {
    version: u16,
    anchors: Vec<TrustAnchorEntry>,
}

#[derive(serde::Deserialize)]
struct TrustAnchorEntry {
    key_id: String,
    public_key_hex: String,
}

#[allow(clippy::too_many_arguments)]
fn verify_spdx_command(
    sbom_path: &str,
    artifact_path: &str,
    policy_bundle_path: &str,
    trust_store_path: &str,
    signatures_path: Option<&str>,
    allow_unsigned_sbom: bool,
    now: Option<i64>,
    current_version: u64,
) -> anyhow::Result<()> {
    use arkhe_core::formal_proof::{LicenseInput, SbomIssuerSignature};
    use arkhe_governance::{
        license_policy::load_verified_license_policy,
        policy_bundle::{SignedPolicyBundle, TrustStore},
    };
    use arkhe_verify_core::license::{
        evaluate, evaluate_spdx_document, MAX_ARTIFACT_BYTES, MAX_SBOM_BYTES,
    };

    let bundle_bytes = bounded_release_read(policy_bundle_path, 256 * 1024)?;
    let bundle: SignedPolicyBundle =
        serde_json::from_slice(&bundle_bytes).context("parse SignedPolicyBundle JSON")?;

    let trust_bytes = bounded_release_read(trust_store_path, 64 * 1024)?;
    let trust_json =
        std::str::from_utf8(&trust_bytes).context("trust store file is not valid UTF-8")?;
    let trust_store = if let Ok(store) =
        arkhe_governance::license_policy::load_trust_store_from_json(trust_json)
    {
        store
    } else {
        let trust_file: TrustStoreFile =
            serde_json::from_slice(&trust_bytes).context("parse TrustStore JSON")?;
        anyhow::ensure!(
            trust_file.version == 1,
            "unsupported trust store schema version: {}",
            trust_file.version
        );
        let mut store = TrustStore::new();
        for anchor in trust_file.anchors {
            let raw_pk = hex::decode(anchor.public_key_hex.trim())
                .with_context(|| format!("decode public_key_hex for {}", anchor.key_id))?;
            let pk: [u8; 32] = raw_pk.try_into().map_err(|_| {
                anyhow::anyhow!("public key for {} must be 32 bytes", anchor.key_id)
            })?;
            store
                .insert(anchor.key_id, pk)
                .map_err(|e| anyhow::anyhow!("invalid trust anchor: {e:?}"))?;
        }
        store
    };

    let effective_now = match now {
        Some(ts) => ts,
        None => i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
        )?,
    };

    let (binding, policy) =
        load_verified_license_policy(&bundle, &trust_store, current_version, effective_now)
            .map_err(|e| anyhow::anyhow!("governance license policy verification failed: {e}"))?;

    let sbom_bytes = bounded_release_read(sbom_path, MAX_SBOM_BYTES)?;
    let spdx_json = String::from_utf8(sbom_bytes).context("SPDX SBOM must be valid UTF-8")?;
    let artifact = bounded_release_read(artifact_path, MAX_ARTIFACT_BYTES)?;

    let sbom_signatures: Vec<SbomIssuerSignature> = match signatures_path {
        Some(path) => {
            let raw = bounded_release_read(path, 64 * 1024)?;
            serde_json::from_slice(&raw).context("parse SBOM signatures JSON")?
        }
        None => Vec::new(),
    };

    let input = LicenseInput {
        spdx_json,
        artifact,
        sbom_signatures,
    };

    let output = if allow_unsigned_sbom && input.sbom_signatures.is_empty() {
        evaluate_spdx_document(&input, &policy.obligations, &policy.permitted_obligations)
            .map_err(anyhow::Error::msg)?
    } else {
        evaluate(&input, &policy).map_err(anyhow::Error::msg)?
    };

    let report = serde_json::json!({
        "compatible": output.compatible,
        "policy_id": binding.policy_id,
        "policy_version": binding.version,
        "policy_digest": hex::encode(binding.policy_digest.0),
        "sbom_digest": hex::encode(output.sbom_digest.0),
        "artifact_digest": hex::encode(output.artifact_digest.0),
        "origin_verified": !input.sbom_signatures.is_empty(),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_and_subcommands_are_valid() {
        Cli::command().debug_assert();
        let parsed = Cli::try_parse_from(["arkhe-verify", "blake3", "616263"]).unwrap();
        assert!(matches!(parsed.command, Command::Blake3 { hex } if hex == "616263"));
        assert!(Cli::try_parse_from(["arkhe-verify", "license", "status"]).is_ok());
        assert!(Cli::try_parse_from([
            "arkhe-verify",
            "verify-c2pa-signature",
            "env.json",
            "roots.json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "arkhe-verify",
            "verify-spdx",
            "--spdx",
            "sbom.spdx.json",
            "--artifact",
            "Cargo.lock",
            "--policy-bundle",
            "config/license-policy.signed.json",
            "--trust",
            "config/license-policy-trust.json",
            "--allow-unsigned-sbom"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["arkhe-verify", "nonexistent"]).is_err());
    }

    #[test]
    fn bounded_release_read_enforces_exact_limit_and_rejects_oversize() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-verify-cli-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        std::fs::write(&file, b"12345").unwrap();
        let path_str = file.to_str().unwrap();

        assert_eq!(bounded_release_read(path_str, 5).unwrap(), b"12345");
        let err = bounded_release_read(path_str, 4).unwrap_err();
        assert!(err.to_string().contains("release input exceeds limit"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entitlement_fails_closed_without_build_time_issuer_keys() {
        if option_env!("ARKHE_LICENSE_PUBKEYS")
            .unwrap_or("")
            .trim()
            .is_empty()
        {
            let err = check_entitlement(b"{}").unwrap_err();
            assert!(err.to_string().contains("no trusted license issuer"));
        }
    }
}
