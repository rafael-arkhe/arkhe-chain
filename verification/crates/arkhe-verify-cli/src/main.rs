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
        /// Path to the SPDX-2.3 JSON SBOM file (required unless `--verify-bundle-only` is set).
        #[arg(long)]
        spdx: Option<String>,
        /// Path to the artifact whose SHA-256 must match the SPDX root package (required unless `--verify-bundle-only` is set).
        #[arg(long)]
        artifact: Option<String>,
        /// Path to the governance-signed SignedPolicyBundle JSON file.
        #[arg(long)]
        policy_bundle: String,
        /// Path to the deployment TrustStore JSON file (`{ "key_id": "<hex_ed25519_pubkey>" }`).
        #[arg(long, alias = "trust-store")]
        trust: String,
        /// Path to a JSON array of `SbomIssuerSignature` entries.
        #[arg(long, alias = "signatures")]
        signature: Option<String>,
        /// Path to an offline Sigstore OIDC `.sigstore.json` bundle attesting the SPDX SBOM.
        #[arg(long)]
        sigstore_bundle: Option<String>,
        /// Path to the Sigstore `trusted_root.json` used with `--sigstore-bundle`.
        #[arg(long)]
        trusted_root: Option<String>,
        /// Path to the pinned Sigstore OIDC identity policy JSON used with `--sigstore-bundle`.
        #[arg(long)]
        sigstore_policy: Option<String>,
        /// Path to `integrations/cosign/cli.mjs` (defaults to `ARKHE_COSIGN_VERIFIER` or `integrations/cosign/cli.mjs`).
        #[arg(long)]
        cosign_verifier: Option<String>,
        /// Verify only the governance-signed `SignedPolicyBundle` against `--trust` without evaluating an SBOM.
        #[arg(long, default_value_t = false)]
        verify_bundle_only: bool,
        /// Verification timestamp in Unix seconds (defaults to current UTC time).
        #[arg(long)]
        now: Option<i64>,
        /// Minimum governance policy version floor (anti-rollback).
        #[arg(long, default_value_t = 1)]
        current_version: u64,
        /// Skip SBOM issuer signature verification (non-release local/PR obligation check only;
        /// governance SignedPolicyBundle signature is still strictly verified).
        #[arg(long, default_value_t = false)]
        allow_unsigned_sbom: bool,
    },
    /// Sign an SPDX-2.3 SBOM and artifact binding with an Ed25519 SBOM issuer key.
    SignSbom {
        #[arg(long)]
        spdx: String,
        #[arg(long)]
        artifact: String,
        #[arg(long)]
        key_id: String,
        /// Environment variable containing the 32-byte hex-encoded Ed25519 signing seed.
        #[arg(long)]
        signing_key_env: Option<String>,
        /// File path containing the 32-byte hex-encoded Ed25519 signing seed.
        #[arg(long)]
        signing_key_file: Option<String>,
        /// Output path for the SbomIssuerSignature JSON array (writes to stdout if omitted).
        #[arg(long)]
        out: Option<String>,
    },
    /// Sign the adopted SPDX-2.3 license obligation policy into a governance SignedPolicyBundle.
    SignLicensePolicy {
        #[arg(long)]
        key_id: String,
        #[arg(long, default_value = "arkhe-governance")]
        issuer: String,
        #[arg(long)]
        sbom_issuer_key_id: String,
        #[arg(long)]
        sbom_issuer_pubkey_hex: String,
        #[arg(long, default_value_t = 1)]
        version: u64,
        #[arg(long, default_value_t = 1)]
        min_version: u64,
        #[arg(long)]
        issued_at: i64,
        #[arg(long)]
        expires_at: i64,
        /// Environment variable containing the 32-byte hex-encoded Ed25519 governance signing seed.
        #[arg(long)]
        signing_key_env: Option<String>,
        /// File path containing the 32-byte hex-encoded Ed25519 governance signing seed.
        #[arg(long)]
        signing_key_file: Option<String>,
        /// Output path for the SignedPolicyBundle JSON file.
        #[arg(long)]
        out_bundle: String,
        /// Optional output path for the public TrustStore JSON file.
        #[arg(long)]
        out_trust_store: Option<String>,
    },
    /// Manage the offline entitlement for paid kits.
    License {
        #[command(subcommand)]
        command: LicenseCommand,
    },
    /// Verifica offline uma semente quantizada .rvqs (cabeçalho fixo de 64 bytes + SHA-256).
    VerifyRvqs {
        /// Caminho do arquivo .rvqs.
        rvqs_file: String,
    },
    /// Verifica offline um container portátil .rvf (manifesto F1, AFiR/MMR e verificador .wasm).
    VerifyRvf {
        /// Caminho do arquivo .rvf.
        rvf_file: String,
        /// Arquivo JSON opcional com lista hexadecimal de chaves públicas ML-DSA-65 confiáveis (AFiR).
        #[arg(long)]
        trust: Option<String>,
        /// Exige ao menos um recibo AFiR v2 válido.
        #[arg(long, default_value_t = false)]
        require_afir: bool,
        /// Exige ao menos um recibo AKG-MMR-v2 válido.
        #[arg(long, default_value_t = false)]
        require_mmr: bool,
        /// Exige que o verificador offline .wasm esteja embarcado no container.
        #[arg(long, default_value_t = false)]
        require_embedded_wasm: bool,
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
        Command::VerifyRvqs { rvqs_file } => {
            let verdict = run_verify_rvqs(&rvqs_file)?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
        }
        Command::VerifyRvf {
            rvf_file,
            trust,
            require_afir,
            require_mmr,
            require_embedded_wasm,
        } => {
            let verdict = run_verify_rvf(
                &rvf_file,
                trust.as_deref(),
                require_afir,
                require_mmr,
                require_embedded_wasm,
            )?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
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
            spdx,
            artifact,
            policy_bundle,
            trust,
            signature,
            sigstore_bundle,
            trusted_root,
            sigstore_policy,
            cosign_verifier,
            verify_bundle_only,
            now,
            current_version,
            allow_unsigned_sbom,
        } => {
            let sigstore_opts = sigstore_bundle.as_deref().map(|bundle| SigstoreVerifyOpts {
                bundle_path: bundle,
                trusted_root_path: trusted_root.as_deref(),
                policy_path: sigstore_policy.as_deref(),
                cosign_verifier_path: cosign_verifier.as_deref(),
            });
            let verdict = run_verify_spdx(
                &policy_bundle,
                &trust,
                spdx.as_deref(),
                artifact.as_deref(),
                signature.as_deref(),
                sigstore_opts,
                current_version,
                now,
                verify_bundle_only,
                allow_unsigned_sbom,
            )?;
            println!("{}", serde_json::to_string_pretty(&verdict)?);
        }
        Command::SignSbom {
            spdx,
            artifact,
            key_id,
            signing_key_env,
            signing_key_file,
            out,
        } => {
            run_sign_sbom(
                &spdx,
                &artifact,
                &key_id,
                signing_key_env.as_deref(),
                signing_key_file.as_deref(),
                out.as_deref(),
            )?;
        }
        Command::SignLicensePolicy {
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
        } => {
            run_sign_license_policy(
                &key_id,
                &issuer,
                &sbom_issuer_key_id,
                &sbom_issuer_pubkey_hex,
                version,
                min_version,
                issued_at,
                expires_at,
                signing_key_env.as_deref(),
                signing_key_file.as_deref(),
                &out_bundle,
                out_trust_store.as_deref(),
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

struct SigstoreVerifyOpts<'a> {
    bundle_path: &'a str,
    trusted_root_path: Option<&'a str>,
    policy_path: Option<&'a str>,
    cosign_verifier_path: Option<&'a str>,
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

    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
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
fn run_verify_spdx(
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
        policy_bundle::SignedPolicyBundle,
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
    let bundle: SignedPolicyBundle = serde_json::from_slice(&bundle_bytes)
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

fn run_sign_sbom(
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
fn run_sign_license_policy(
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
        std::fs::write(
            ts_path,
            format!("{}\n", serde_json::to_string_pretty(&ts)?),
        )
        .with_context(|| format!("write {ts_path}"))?;
    }
    Ok(())
}

fn run_verify_rvqs(rvqs_file: &str) -> anyhow::Result<serde_json::Value> {
    use arkhe_verify_core::rvqs::{verify_rvqs, RVQS_HEADER_LEN, RVQS_MAX_PAYLOAD_BYTES};
    let max_bytes = RVQS_HEADER_LEN.saturating_add(RVQS_MAX_PAYLOAD_BYTES as usize);
    let bytes = bounded_release_read(rvqs_file, max_bytes)?;
    let seed = verify_rvqs(&bytes).map_err(anyhow::Error::msg)?;
    Ok(serde_json::json!({
        "status": "verified",
        "version": seed.header.version,
        "quantization_scheme": seed.header.quantization_scheme,
        "flags": seed.header.flags,
        "dimension": seed.header.dimension,
        "payload_len": seed.header.payload_len,
        "seed_epoch": seed.header.seed_epoch,
        "payload_sha256": hex::encode(seed.header.payload_sha256),
    }))
}

fn run_verify_rvf(
    rvf_file: &str,
    trust_file: Option<&str>,
    require_afir: bool,
    require_mmr: bool,
    require_embedded_wasm: bool,
) -> anyhow::Result<serde_json::Value> {
    use arkhe_verify_core::rvf::{
        verify_rvf, RvfValidationOptions, RVF_HEADER_LEN, RVF_MAX_BODY_BYTES,
    };
    let max_bytes = RVF_HEADER_LEN.saturating_add(RVF_MAX_BODY_BYTES as usize);
    let bytes = bounded_release_read(rvf_file, max_bytes)?;
    let trusted_afir_public_keys = if let Some(path) = trust_file {
        let hex_keys: Vec<String> =
            serde_json::from_slice(&bounded_release_read(path, 1024 * 1024)?)?;
        hex_keys
            .into_iter()
            .map(|h| hex::decode(h).context("chave pública AFiR hexadecimal inválida"))
            .collect::<anyhow::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let options = RvfValidationOptions {
        trusted_afir_public_keys,
        require_afir,
        require_mmr,
        require_embedded_wasm,
    };
    let report = verify_rvf(&bytes, &options).map_err(anyhow::Error::msg)?;
    Ok(serde_json::to_value(report)?)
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
        assert!(Cli::try_parse_from([
            "arkhe-verify",
            "verify-spdx",
            "--policy-bundle",
            "config/license-policy.signed.json",
            "--trust",
            "config/license-policy-trust.json",
            "--verify-bundle-only"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "arkhe-verify",
            "sign-sbom",
            "--spdx",
            "sbom.spdx.json",
            "--artifact",
            "Cargo.lock",
            "--key-id",
            "arkhe-release-sbom-issuer-v1",
            "--signing-key-env",
            "ARKHE_SBOM_ISSUER_KEY_HEX",
            "--out",
            "sbom.sig.json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "arkhe-verify",
            "verify-spdx",
            "--spdx",
            "sbom.spdx.json",
            "--artifact",
            "release.zip",
            "--policy-bundle",
            "config/license-policy.signed.json",
            "--trust-store",
            "config/license-policy-trust.json",
            "--sigstore-bundle",
            "sbom.spdx.json.sigstore.json",
            "--trusted-root",
            "trusted_root.json",
            "--sigstore-policy",
            "policy.json"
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

    #[test]
    fn verify_spdx_accepts_valid_signed_sbom_and_rejects_tampering_expiry_or_disallowed_license() {
        use arkhe_core::formal_proof::LicensePolicy;
        use arkhe_governance::license_policy::{
            adopted_obligation_table, sign_license_policy_bundle,
        };
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeMap;

        let dir =
            std::env::temp_dir().join(format!("arkhe-verify-spdx-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let gov_seed = [0x11u8; 32];
        let sbom_seed = [0x22u8; 32];
        let gov_key = SigningKey::from_bytes(&gov_seed);
        let sbom_key = SigningKey::from_bytes(&sbom_seed);

        let sbom_key_file = dir.join("sbom.key");
        std::fs::write(&sbom_key_file, hex::encode(sbom_seed)).unwrap();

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
                "sbom-issuer-v1".into(),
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

        let bundle_path = dir.join("bundle.json");
        let trust_path = dir.join("trust.json");
        std::fs::write(&bundle_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
        std::fs::write(
            &trust_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "gov-root-v1": hex::encode(gov_key.verifying_key().to_bytes()),
            }))
            .unwrap(),
        )
        .unwrap();

        // Bundle-only verification passes without SBOM/artifact.
        let bundle_verdict = run_verify_spdx(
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
        .unwrap();
        assert_eq!(
            bundle_verdict["status"],
            serde_json::json!("bundle_verified")
        );
        assert_eq!(bundle_verdict["policy_version"], serde_json::json!(2));

        let artifact_path = dir.join("artifact.bin");
        let artifact_bytes = b"arkhe-release-binary-bytes";
        std::fs::write(&artifact_path, artifact_bytes).unwrap();
        let artifact_sha = hex::encode(arkhe_verify_core::hash::sha256(artifact_bytes));

        let build_spdx = |license: &str| {
            serde_json::json!({
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "name": "arkhe-test-sbom",
                "documentNamespace": "https://arkhe.os/spdx/test-1",
                "creationInfo": {
                    "creators": ["Tool: arkhe-sbom-generator"],
                    "created": "2026-12-13T00:00:00Z"
                },
                "documentDescribes": ["SPDXRef-Package-root"],
                "packages": [{
                    "SPDXID": "SPDXRef-Package-root",
                    "name": "arkhe-test",
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": false,
                    "licenseConcluded": license,
                    "licenseDeclared": license,
                    "copyrightText": "Copyright 2026 Arkhe",
                    "checksums": [{"algorithm": "SHA256", "checksumValue": artifact_sha}]
                }]
            })
            .to_string()
        };

        let spdx_path = dir.join("sbom.spdx.json");
        std::fs::write(&spdx_path, build_spdx("Apache-2.0 OR MIT")).unwrap();

        let sig_path = dir.join("sbom.sig.json");
        run_sign_sbom(
            spdx_path.to_str().unwrap(),
            artifact_path.to_str().unwrap(),
            "sbom-issuer-v1",
            None,
            Some(sbom_key_file.to_str().unwrap()),
            Some(sig_path.to_str().unwrap()),
        )
        .unwrap();

        // Bundle-only verification passes without --spdx/--artifact.
        let bundle_only = run_verify_spdx(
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
        .unwrap();
        assert_eq!(bundle_only["status"], serde_json::json!("bundle_verified"));
        assert_eq!(bundle_only["policy_version"], serde_json::json!(2));

        // Valid signed SBOM passes.
        let verdict = run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            Some(spdx_path.to_str().unwrap()),
            Some(artifact_path.to_str().unwrap()),
            Some(sig_path.to_str().unwrap()),
            None,
            1,
            Some(1_500),
            false,
            false,
        )
        .unwrap();
        assert_eq!(verdict["compatible"], serde_json::json!(true));
        assert_eq!(verdict["policy_version"], serde_json::json!(2));

        // Missing signature fails closed when --allow-unsigned-sbom is false.
        assert!(run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            Some(spdx_path.to_str().unwrap()),
            Some(artifact_path.to_str().unwrap()),
            None,
            None,
            1,
            Some(1_500),
            false,
            false,
        )
        .is_err());

        // --verify-bundle-only succeeds without SBOM or artifact.
        let bundle_only = run_verify_spdx(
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
        .unwrap();
        assert_eq!(bundle_only["status"], serde_json::json!("bundle_verified"));

        // Expired bundle rejected.
        let expired_err = run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            Some(spdx_path.to_str().unwrap()),
            Some(artifact_path.to_str().unwrap()),
            Some(sig_path.to_str().unwrap()),
            None,
            1,
            Some(2_000),
            false,
            false,
        )
        .unwrap_err();
        assert!(expired_err.to_string().contains("Expired"));

        // Tampered SBOM rejected.
        let tampered_spdx = dir.join("tampered.spdx.json");
        std::fs::write(&tampered_spdx, build_spdx("MIT")).unwrap();
        assert!(run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            Some(tampered_spdx.to_str().unwrap()),
            Some(artifact_path.to_str().unwrap()),
            Some(sig_path.to_str().unwrap()),
            None,
            1,
            Some(1_500),
            false,
            false,
        )
        .is_err());

        // Disallowed license (GPL-3.0-only), even when validly signed by SBOM issuer, rejected.
        let gpl_spdx = dir.join("gpl.spdx.json");
        let gpl_sig = dir.join("gpl.sig.json");
        std::fs::write(&gpl_spdx, build_spdx("GPL-3.0-only")).unwrap();
        run_sign_sbom(
            gpl_spdx.to_str().unwrap(),
            artifact_path.to_str().unwrap(),
            "sbom-issuer-v1",
            None,
            Some(sbom_key_file.to_str().unwrap()),
            Some(gpl_sig.to_str().unwrap()),
        )
        .unwrap();
        assert!(run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            Some(gpl_spdx.to_str().unwrap()),
            Some(artifact_path.to_str().unwrap()),
            Some(gpl_sig.to_str().unwrap()),
            None,
            1,
            Some(1_500),
            false,
            false,
        )
        .is_err());

        // Canonical repository policy bundle verifies in --verify-bundle-only mode.
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let canonical_verdict = run_verify_spdx(
            repo_root
                .join("config/license-policy.signed.json")
                .to_str()
                .unwrap(),
            repo_root
                .join("config/license-policy-trust.json")
                .to_str()
                .unwrap(),
            None,
            None,
            None,
            None,
            1,
            Some(1_797_156_924),
            true,
            false,
        )
        .unwrap();
        assert_eq!(
            canonical_verdict["status"],
            serde_json::json!("bundle_verified")
        );

        // Sigstore OIDC delegation verifies report and fails closed on trusted_root digest mismatch.
        let trusted_root_path = dir.join("trusted_root.json");
        std::fs::write(&trusted_root_path, br#"{"mediaType":"test-root"}"#).unwrap();
        let root_sha = hex::encode(arkhe_verify_core::hash::sha256(
            br#"{"mediaType":"test-root"}"#,
        ));
        let spdx_sha = hex::encode(arkhe_verify_core::hash::sha256(
            &std::fs::read(&spdx_path).unwrap(),
        ));
        let sigstore_bundle_path = dir.join("sbom.spdx.json.sigstore.json");
        std::fs::write(&sigstore_bundle_path, b"{}").unwrap();
        let sigstore_policy_path = dir.join("sigstore-policy.json");
        std::fs::write(
            &sigstore_policy_path,
            serde_json::json!({
                "certificateIdentity": "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/arkhe-verify-release.yml@refs/heads/main",
                "certificateOidcIssuer": "https://token.actions.githubusercontent.com",
                "trustedRootSha256": root_sha,
                "earliestSigningTime": 1_000,
                "latestSigningTime": 2_000
            })
            .to_string(),
        )
        .unwrap();
        let mock_verifier = dir.join("mock-cosign-cli.mjs");
        std::fs::write(
            &mock_verifier,
            format!(
                r#"console.log(JSON.stringify({{
  valid: true,
  artifact_sha256: "{spdx_sha}",
  certificate_identity: "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/arkhe-verify-release.yml@refs/heads/main",
  certificate_oidc_issuer: "https://token.actions.githubusercontent.com"
}}));"#
            ),
        )
        .unwrap();

        let sigstore_verdict = run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            Some(spdx_path.to_str().unwrap()),
            Some(artifact_path.to_str().unwrap()),
            None,
            Some(SigstoreVerifyOpts {
                bundle_path: sigstore_bundle_path.to_str().unwrap(),
                trusted_root_path: Some(trusted_root_path.to_str().unwrap()),
                policy_path: Some(sigstore_policy_path.to_str().unwrap()),
                cosign_verifier_path: Some(mock_verifier.to_str().unwrap()),
            }),
            1,
            Some(1_500),
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            sigstore_verdict["sbom_origin_verification"],
            serde_json::json!("sigstore-oidc")
        );
        assert_eq!(sigstore_verdict["compatible"], serde_json::json!(true));

        // Mismatched trusted_root.json digest fails closed before invoking verifier.
        std::fs::write(&trusted_root_path, br#"{"mediaType":"tampered-root"}"#).unwrap();
        let root_err = run_verify_spdx(
            bundle_path.to_str().unwrap(),
            trust_path.to_str().unwrap(),
            Some(spdx_path.to_str().unwrap()),
            Some(artifact_path.to_str().unwrap()),
            None,
            Some(SigstoreVerifyOpts {
                bundle_path: sigstore_bundle_path.to_str().unwrap(),
                trusted_root_path: Some(trusted_root_path.to_str().unwrap()),
                policy_path: Some(sigstore_policy_path.to_str().unwrap()),
                cosign_verifier_path: Some(mock_verifier.to_str().unwrap()),
            }),
            1,
            Some(1_500),
            false,
            false,
        )
        .unwrap_err();
        assert!(root_err
            .to_string()
            .contains("does not match policy trustedRootSha256"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_verify_rvqs_and_rvf_fail_closed_consumer_contract() {
        use arkhe_verify_core::mmr::build_append_root_and_proof_from_peaks;
        use arkhe_verify_core::rvf::{
            pack_rvf, EvidenceSection, F1ManifestSection, MmrReceiptEntry, RvfContainer,
            WasmVerifierDescriptor, WasmVerifierMode, F1_MANIFEST_SCHEMA_VERSION, WASM_MAGIC,
        };
        use arkhe_verify_core::rvqs::{
            pack_rvqs, QuantizationScheme, RVQS_FLAG_BOUND_TO_F1, RVQS_FLAG_DETERMINISTIC,
        };

        let dir = std::env::temp_dir().join(format!("arkhe-verify-rvf-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let seed_bytes = pack_rvqs(
            QuantizationScheme::Ternary158Bit,
            RVQS_FLAG_DETERMINISTIC | RVQS_FLAG_BOUND_TO_F1,
            256,
            42,
            b"quantized-seed-weights-v1",
        )
        .unwrap();
        let rvqs_path = dir.join("seed.rvqs");
        std::fs::write(&rvqs_path, &seed_bytes).unwrap();

        let rvqs_report = run_verify_rvqs(rvqs_path.to_str().unwrap()).unwrap();
        assert_eq!(rvqs_report["version"], serde_json::json!(1));
        assert_eq!(rvqs_report["dimension"], serde_json::json!(256));

        // Corromper magic bytes da semente .rvqs deve falhar de forma fechada no CLI.
        let mut tampered_rvqs = seed_bytes.clone();
        tampered_rvqs[0] ^= 0xFF;
        let bad_rvqs_path = dir.join("bad_magic.rvqs");
        std::fs::write(&bad_rvqs_path, &tampered_rvqs).unwrap();
        assert!(run_verify_rvqs(bad_rvqs_path.to_str().unwrap()).is_err());

        // Construir container .rvf válido com manifesto F1, prova AKG-MMR-v2, .wasm e .rvqs.
        let leaf = b"f1-episode-receipt-leaf-01";
        let (root, proof) = build_append_root_and_proof_from_peaks(0, &[], leaf).unwrap();
        let root_hex = hex::encode(root);
        let mut wasm_bytes = WASM_MAGIC.to_vec();
        wasm_bytes.extend_from_slice(&[1, 0, 0, 0, 0x00, 0x08, 0x04, 0x6e, 0x61, 0x6d, 0x65]);
        let wasm_sha256 = hex::encode(arkhe_verify_core::hash::sha256(&wasm_bytes));
        let seed_sha256 = hex::encode(arkhe_verify_core::hash::sha256(&seed_bytes));

        let container = RvfContainer {
            manifest: F1ManifestSection {
                schema_version: F1_MANIFEST_SCHEMA_VERSION.to_string(),
                experiment_id: "exp-f1-cli-001".to_string(),
                model_id: "arkhe-bitllm-100m-v1".to_string(),
                artifact_digest_sha256: hex::encode(arkhe_verify_core::hash::sha256(b"artifact")),
                dataset_digest_sha256: hex::encode(arkhe_verify_core::hash::sha256(b"dataset")),
                seeds: vec![7, 13, 42],
                wasm_verifier_sha256: wasm_sha256.clone(),
                mmr_root_sha256: Some(root_hex.clone()),
                rvqs_seed_sha256: Some(seed_sha256),
            },
            evidence: EvidenceSection {
                afir_receipts: Vec::new(),
                mmr_receipts: vec![MmrReceiptEntry {
                    leaf_payload_hex: hex::encode(leaf),
                    root_hex,
                    proof,
                }],
            },
            wasm_verifier: WasmVerifierDescriptor {
                module_id: "arkhe-verify-wasm".to_string(),
                abi_version: arkhe_verify_core::agi_invariants::abi_version(),
                wasm_sha256,
                mode: WasmVerifierMode::Embedded,
            },
            wasm_bytes,
            rvqs_seed_bytes: Some(seed_bytes),
        };
        let rvf_bytes = pack_rvf(&container).unwrap();
        let rvf_path = dir.join("bundle.rvf");
        std::fs::write(&rvf_path, &rvf_bytes).unwrap();

        let rvf_report =
            run_verify_rvf(rvf_path.to_str().unwrap(), None, false, true, true).unwrap();
        assert_eq!(rvf_report["experiment_id"], serde_json::json!("exp-f1-cli-001"));
        assert_eq!(rvf_report["mmr_receipts_verified"], serde_json::json!(1));
        assert_eq!(rvf_report["wasm_embedded"], serde_json::json!(true));

        // Adulterar último byte do container .rvf deve falhar de forma fechada no CLI.
        let mut tampered_rvf = rvf_bytes.clone();
        let last = tampered_rvf.len() - 1;
        tampered_rvf[last] ^= 0x01;
        let bad_rvf_path = dir.join("tampered.rvf");
        std::fs::write(&bad_rvf_path, &tampered_rvf).unwrap();
        assert!(run_verify_rvf(bad_rvf_path.to_str().unwrap(), None, false, true, true).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
