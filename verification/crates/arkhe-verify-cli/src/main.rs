mod release_spdx;

use anyhow::Context;
use clap::{Parser, Subcommand};
use release_spdx::{
    bounded_release_read, run_sign_license_policy, run_sign_sbom, run_verify_spdx,
    SigstoreVerifyOpts,
};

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
    /// Verifica offline um envelope de execução quântica em modo fail-closed,
    /// rejeitando `authority_eligible=true`, chaves duplicadas, proveniência adulterada,
    /// ausência de `observational_payload_sha256` (salvo `--allow-legacy-unbound-payload`)
    /// ou ausência de `calibration_timestamp` em regimes ruidosos/QPU.
    VerifyQuantumEnvelope {
        /// Caminho do arquivo JSON do envelope quântico.
        envelope_file: String,
        /// Arquivo JSON opcional com recibo de verificação independente
        /// (`{"verifier_id": "...", "evidence_digest_sha256": "..."}`).
        #[arg(long)]
        independent_receipt: Option<String>,
        /// Exige recibo de verificação independente vinculado ao `payload_sha256` do envelope.
        #[arg(long, default_value_t = false)]
        require_authority: bool,
        /// Opt-in temporário documentado (janela de transição v1.0.0 até 2027-06-30) para
        /// aceitar envelopes legados sem `provenance_signature.observational_payload_sha256`.
        #[arg(long, default_value_t = false)]
        allow_legacy_unbound_payload: bool,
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
            println!("{}", run_verify_gguf(&json_file)?);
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
        Command::VerifyQuantumEnvelope {
            envelope_file,
            independent_receipt,
            require_authority,
            allow_legacy_unbound_payload,
        } => {
            let verdict = run_verify_quantum_envelope(
                &envelope_file,
                independent_receipt.as_deref(),
                require_authority,
                allow_legacy_unbound_payload,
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
            println!("{}", run_verify_c2pa(&json_file)?);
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

const MAX_LICENSE_ISSUER_URL_LEN: usize = 2048;
const MAX_ACTIVATION_ERROR_BODY_BYTES: u64 = 4096;

/// Valida a URL base do emissor de licença sob a política canônica anti-SSRF
/// (HTTPS-only em produção, sem `userinfo`, sem IPs privados/loopback/IMDS e sem query/fragmento)
/// e retorna o endpoint normalizado `/v1/activate`.
fn validate_license_issuer_url_with_policy(
    issuer: &str,
    allow_loopback: bool,
) -> anyhow::Result<String> {
    let policy = if allow_loopback {
        arkhe_core::egress::EgressUrlPolicy::HTTPS_OR_LOOPBACK_HTTP
    } else {
        arkhe_core::egress::EgressUrlPolicy::STRICT_HTTPS_NO_QUERY
    };
    let trimmed = issuer.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LICENSE_ISSUER_URL_LEN {
        anyhow::bail!(
            "license issuer URL rejected: URL vazia ou excede limite de {MAX_LICENSE_ISSUER_URL_LEN} bytes"
        );
    }
    if !policy.allow_query_and_fragment && trimmed.contains('#') {
        anyhow::bail!("license issuer URL rejected: fragmento não permitido na URL base");
    }
    let base_uri = arkhe_core::egress::validate_ureq_endpoint(trimmed, allow_loopback)
        .map_err(|err| anyhow::anyhow!("license issuer URL rejected: {err}"))?;
    if !policy.allow_loopback_http
        && !base_uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        anyhow::bail!("license issuer URL rejected: esquema HTTPS obrigatório");
    }
    if !policy.allow_query_and_fragment && base_uri.query().is_some() {
        anyhow::bail!("license issuer URL rejected: query string não permitida na URL base");
    }

    let url = format!("{}/v1/activate", trimmed.trim_end_matches('/'));
    if url.len() > MAX_LICENSE_ISSUER_URL_LEN {
        anyhow::bail!(
            "license issuer URL rejected: URL final excede limite de {MAX_LICENSE_ISSUER_URL_LEN} bytes"
        );
    }
    arkhe_core::egress::validate_ureq_endpoint(&url, allow_loopback)
        .map_err(|err| anyhow::anyhow!("license issuer URL rejected: {err}"))?;
    Ok(url)
}

fn validate_license_issuer_url(issuer: &str) -> anyhow::Result<String> {
    validate_license_issuer_url_with_policy(issuer, false)
}

fn activate_license_request_with_policy(
    issuer: &str,
    key: &str,
    name: &str,
    allow_loopback: bool,
) -> anyhow::Result<Vec<u8>> {
    use arkhe_verify_core::entitlement::MAX_TOKEN;
    use std::io::Read;

    let url = if allow_loopback {
        validate_license_issuer_url_with_policy(issuer, true)?
    } else {
        validate_license_issuer_url(issuer)?
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "key": key.trim(),
        "instance_name": name
    }))?;
    let agent_config = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .max_redirects(0)
        .max_redirects_will_error(true)
        .http_status_as_error(false)
        .proxy(None)
        .build();
    let agent = arkhe_core::egress::build_hardened_ureq_agent(agent_config, allow_loopback);
    let mut response = agent
        .post(&url)
        .header("content-type", "application/json")
        .send(body.as_slice())
        .map_err(|e| anyhow::Error::new(e).context("contact license issuer"))?;
    let status = response.status().as_u16();
    if !(200..300).contains(&status) {
        let err_body = response
            .body_mut()
            .with_config()
            .limit(MAX_ACTIVATION_ERROR_BODY_BYTES)
            .read_to_string()
            .unwrap_or_default();
        anyhow::bail!("activation refused ({status}): {err_body}");
    }
    let mut raw = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_TOKEN as u64 + 1)
        .read_to_end(&mut raw)?;
    Ok(raw)
}

fn activate_license_request(issuer: &str, key: &str, name: &str) -> anyhow::Result<Vec<u8>> {
    activate_license_request_with_policy(issuer, key, name, false)
}

fn activate_license(issuer: &str, key: &str, name: &str) -> anyhow::Result<()> {
    let raw = activate_license_request(issuer, key, name)?;
    store_entitlement(&raw)
}

fn license(command: LicenseCommand) -> anyhow::Result<()> {
    use arkhe_verify_core::entitlement::MAX_TOKEN;
    match command {
        LicenseCommand::Activate { key, issuer, name } => {
            let issuer = issuer
                .or_else(|| std::env::var("ARKHE_LICENSE_ISSUER").ok())
                .context("pass --issuer or set ARKHE_LICENSE_ISSUER")?;
            let name = name
                .or_else(|| std::env::var("COMPUTERNAME").ok())
                .or_else(|| std::env::var("HOSTNAME").ok())
                .unwrap_or_else(|| "arkhe-verify".into());
            activate_license(&issuer, &key, &name)?;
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

fn run_verify_gguf(json_file: &str) -> anyhow::Result<String> {
    use arkhe_verify_core::c2pa::signature::MAX_STANDARD_INPUT_BYTES;
    let raw = bounded_release_read(json_file, MAX_STANDARD_INPUT_BYTES)
        .with_context(|| format!("read {json_file}"))?;
    let v = arkhe_verify_core::parse_json_value_no_duplicate_keys(&raw)
        .with_context(|| format!("parse GGUF metadata JSON {json_file}"))?;
    let cbor = arkhe_verify_core::gguf::canonical::canonicalize_metadata(&v)?;
    Ok(hex::encode(cbor))
}

fn run_verify_c2pa(json_file: &str) -> anyhow::Result<String> {
    use arkhe_verify_core::c2pa::signature::MAX_STANDARD_INPUT_BYTES;
    let raw = bounded_release_read(json_file, MAX_STANDARD_INPUT_BYTES)
        .with_context(|| format!("read {json_file}"))?;
    let v = arkhe_verify_core::parse_json_value_no_duplicate_keys(&raw)
        .with_context(|| format!("parse C2PA claim JSON {json_file}"))?;
    let cbor = arkhe_verify_core::c2pa::claim::canonicalize_claim_v2(&v)?;
    Ok(hex::encode(cbor))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IndependentReceiptInput {
    verifier_id: String,
    evidence_digest_sha256: String,
}

fn run_verify_quantum_envelope(
    envelope_file: &str,
    independent_receipt_file: Option<&str>,
    require_authority: bool,
    allow_legacy_unbound_payload: bool,
) -> anyhow::Result<serde_json::Value> {
    use arkhe_verify_core::c2pa::signature::MAX_STANDARD_INPUT_BYTES;
    use arkhe_verify_core::quantum_envelope::{
        compute_provenance_payload_sha256, parse_and_validate_quantum_envelope,
        require_bound_observational_payload, require_independent_verification_for_authority,
        IndependentVerificationReceipt,
    };

    let raw = bounded_release_read(envelope_file, MAX_STANDARD_INPUT_BYTES)
        .with_context(|| format!("read {envelope_file}"))?;
    let envelope = parse_and_validate_quantum_envelope(&raw)
        .with_context(|| format!("validate quantum execution envelope {envelope_file}"))?;
    if !allow_legacy_unbound_payload {
        require_bound_observational_payload(&envelope).with_context(|| {
            format!("verify bound observational_payload_sha256 for {envelope_file}")
        })?;
    }
    let payload_sha256 = compute_provenance_payload_sha256(&envelope);

    let receipt = if let Some(receipt_path) = independent_receipt_file {
        let receipt_raw = bounded_release_read(receipt_path, MAX_STANDARD_INPUT_BYTES)
            .with_context(|| format!("read {receipt_path}"))?;
        let parsed: IndependentReceiptInput =
            arkhe_verify_core::from_json_slice_strict(&receipt_raw)
                .with_context(|| format!("parse independent receipt JSON {receipt_path}"))?;
        Some(IndependentVerificationReceipt {
            verifier_id: parsed.verifier_id,
            evidence_digest_sha256: parsed.evidence_digest_sha256,
        })
    } else {
        None
    };

    let verified_receipt = if require_authority || receipt.is_some() {
        Some(
            require_independent_verification_for_authority(&envelope, receipt.as_ref())
                .with_context(|| {
                    format!("verify independent authority receipt for {envelope_file}")
                })?,
        )
    } else {
        None
    };

    Ok(serde_json::json!({
        "status": "verified",
        "schema_version": envelope.schema_version,
        "execution_regime": envelope.execution_regime.as_str(),
        "provider": envelope.provider.as_str(),
        "backend_name": envelope.backend_name,
        "circuit_ir_format": envelope.circuit_ir_format.as_str(),
        "circuit_hash": envelope.circuit_hash,
        "shots": envelope.shots,
        "noise_model_applied": envelope.noise_model_applied,
        "authority_eligible": envelope.authority_eligible,
        "payload_sha256": payload_sha256,
        "observational_payload_sha256": envelope.provenance_signature.observational_payload_sha256,
        "legacy_unbound_payload_allowed": allow_legacy_unbound_payload,
        "authority_proof_granted": verified_receipt.is_some(),
        "independent_verifier_id": verified_receipt.map(|r| r.verifier_id.as_str()),
    }))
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
        assert_eq!(
            rvf_report["experiment_id"],
            serde_json::json!("exp-f1-cli-001")
        );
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

    #[test]
    fn license_activate_rejects_http_imds_userinfo_and_redirects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use std::time::Duration;

        let secret_key = "arkhe-secret-license-key-do-not-leak-9f8e7d";

        assert_eq!(
            validate_license_issuer_url("https://license.arkhe.os/").unwrap(),
            "https://license.arkhe.os/v1/activate"
        );
        assert_eq!(
            validate_license_issuer_url("https://license.arkhe.os/api").unwrap(),
            "https://license.arkhe.os/api/v1/activate"
        );

        // 1. Rejeição fail-closed de HTTP em texto claro, IMDS IPv4/IPv6, RFC1918, userinfo, query/fragmento e loopback em produção.
        for forbidden_issuer in [
            "http://issuer.example",
            "http://license.arkhe.os",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal",
            "https://10.0.0.1",
            "https://127.0.0.1",
            "http://127.0.0.1:8080",
            "https://localhost:8443",
            "https://user:pass@issuer.example",
            "https://license.arkhe.os?redirect=1",
            "https://license.arkhe.os#frag",
        ] {
            let url_err = validate_license_issuer_url(forbidden_issuer).expect_err(&format!(
                "validate_license_issuer_url deve rejeitar {forbidden_issuer}"
            ));
            assert!(
                !url_err.to_string().contains(secret_key),
                "erro de validação não deve vazar a chave"
            );

            let req_err = activate_license_request(forbidden_issuer, secret_key, "test-node")
                .expect_err(&format!(
                    "activate_license_request deve rejeitar {forbidden_issuer}"
                ));
            let msg = req_err.to_string();
            assert!(
                msg.contains("license issuer URL rejected"),
                "rejeição deve vir da política de egresso para {forbidden_issuer}, obtido: {msg}"
            );
            assert!(
                !msg.contains(secret_key),
                "mensagem de erro não deve vazar a chave para {forbidden_issuer}"
            );

            let cmd_err = license(LicenseCommand::Activate {
                key: secret_key.to_string(),
                issuer: Some(forbidden_issuer.to_string()),
                name: Some("test-node".to_string()),
            })
            .expect_err(&format!(
                "license(Activate) deve rejeitar {forbidden_issuer} antes da rede"
            ));
            assert!(
                cmd_err.to_string().contains("license issuer URL rejected"),
                "license(Activate) deve rejeitar {forbidden_issuer} via política de egresso, obtido: {cmd_err:#}"
            );
        }

        // 2. Rejeição fail-closed de redirecionamentos HTTP 302/307/308 sem seguir Location nem vazar `key`.
        for status_line in [
            "302 Found",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let sink_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            sink_listener.set_nonblocking(true).unwrap();
            let sink_addr = sink_listener.local_addr().unwrap();
            let sink_hit = Arc::new(AtomicBool::new(false));
            let sink_done = Arc::new(AtomicBool::new(false));
            let sink_hit_bg = Arc::clone(&sink_hit);
            let sink_done_bg = Arc::clone(&sink_done);

            let sink_thread = std::thread::spawn(move || {
                while !sink_done_bg.load(Ordering::SeqCst) {
                    match sink_listener.accept() {
                        Ok((mut stream, _)) => {
                            sink_hit_bg.store(true, Ordering::SeqCst);
                            let mut buf = [0u8; 1024];
                            let _ = stream.read(&mut buf);
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nstolen",
                            );
                            break;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let redirect_addr = redirect_listener.local_addr().unwrap();
            let redirect_response = format!(
                "HTTP/1.1 {status_line}\r\nLocation: http://{sink_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );

            let redirect_thread = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = redirect_listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(redirect_response.as_bytes());
                }
            });

            let issuer = format!("http://{redirect_addr}");
            let result =
                activate_license_request_with_policy(&issuer, secret_key, "test-node", true);

            let _ = redirect_thread.join();
            sink_done.store(true, Ordering::SeqCst);
            let _ = sink_thread.join();

            let err = result.expect_err(&format!(
                "activate_license_request deve rejeitar redirecionamento {status_line}"
            ));
            assert!(
                !sink_hit.load(Ordering::SeqCst),
                "cliente HTTP não deve seguir {status_line} nem enviar `key` ao destino de Location"
            );
            assert!(
                !err.to_string().contains(secret_key),
                "erro de redirecionamento {status_line} não deve vazar `key`"
            );
        }
    }

    #[test]
    fn cli_verify_gguf_and_c2pa_reject_duplicate_keys_and_oversized_inputs() {
        use arkhe_verify_core::c2pa::signature::MAX_STANDARD_INPUT_BYTES;

        let dir =
            std::env::temp_dir().join(format!("arkhe_cli_json_dup_keys_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. VerifyGguf: aceita JSON válido, rejeita chave duplicada (raiz e aninhada) e rejeita entrada acima do limite.
        let gguf_ok = dir.join("gguf_ok.json");
        std::fs::write(
            &gguf_ok,
            r#"{"general.architecture":"llama","meta":{"k":1}}"#,
        )
        .unwrap();
        assert!(run_verify_gguf(gguf_ok.to_str().unwrap()).is_ok());

        let gguf_dup_root = dir.join("gguf_dup_root.json");
        std::fs::write(
            &gguf_dup_root,
            r#"{"general.architecture":"llama","general.architecture":"evil"}"#,
        )
        .unwrap();
        let err = run_verify_gguf(gguf_dup_root.to_str().unwrap()).unwrap_err();
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("duplicate JSON object key"),
            "run_verify_gguf deve rejeitar chave duplicada na raiz, obtido: {err_chain}"
        );

        let gguf_dup_nested = dir.join("gguf_dup_nested.json");
        std::fs::write(
            &gguf_dup_nested,
            r#"{"general.architecture":"llama","meta":{"k":1,"k":2}}"#,
        )
        .unwrap();
        let err = run_verify_gguf(gguf_dup_nested.to_str().unwrap()).unwrap_err();
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("duplicate JSON object key"),
            "run_verify_gguf deve rejeitar chave duplicada aninhada, obtido: {err_chain}"
        );

        let gguf_oversized = dir.join("gguf_oversized.json");
        std::fs::write(&gguf_oversized, vec![b' '; MAX_STANDARD_INPUT_BYTES + 1]).unwrap();
        let err = run_verify_gguf(gguf_oversized.to_str().unwrap()).unwrap_err();
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("exceeds limit"),
            "run_verify_gguf deve rejeitar arquivo acima do limite, obtido: {err_chain}"
        );

        // 2. VerifyC2pa: aceita JSON válido, rejeita chave duplicada e rejeita entrada acima do limite.
        let c2pa_ok = dir.join("c2pa_ok.json");
        std::fs::write(
            &c2pa_ok,
            r#"{"instanceID":"id-1","claim_generator_info":[{"name":"arkhe"}],"signature":"sig","created_assertions":[]}"#,
        )
        .unwrap();
        assert!(run_verify_c2pa(c2pa_ok.to_str().unwrap()).is_ok());

        let c2pa_dup = dir.join("c2pa_dup.json");
        std::fs::write(
            &c2pa_dup,
            r#"{"instanceID":"id-1","instanceID":"id-2","claim_generator_info":[{"name":"arkhe"}],"signature":"sig","created_assertions":[]}"#,
        )
        .unwrap();
        let err = run_verify_c2pa(c2pa_dup.to_str().unwrap()).unwrap_err();
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("duplicate JSON object key"),
            "run_verify_c2pa deve rejeitar chave duplicada, obtido: {err_chain}"
        );

        let c2pa_oversized = dir.join("c2pa_oversized.json");
        std::fs::write(&c2pa_oversized, vec![b' '; MAX_STANDARD_INPUT_BYTES + 1]).unwrap();
        let err = run_verify_c2pa(c2pa_oversized.to_str().unwrap()).unwrap_err();
        let err_chain = format!("{err:#}");
        assert!(
            err_chain.contains("exceeds limit"),
            "run_verify_c2pa deve rejeitar arquivo acima do limite, obtido: {err_chain}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_verify_gguf_and_c2pa_reject_duplicate_json_keys_and_oversized_inputs() {
        use arkhe_verify_core::c2pa::signature::MAX_STANDARD_INPUT_BYTES;

        let dir = std::env::temp_dir().join(format!(
            "arkhe-verify-strict-json-cli-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. GGUF: baseline válido passa; chave duplicada e arquivo acima do limite falham fechado.
        let valid_gguf = dir.join("valid_gguf.json");
        std::fs::write(&valid_gguf, br#"{"general.architecture":"llama"}"#).unwrap();
        assert!(run_verify_gguf(valid_gguf.to_str().unwrap()).is_ok());

        let dup_gguf = dir.join("dup_gguf.json");
        std::fs::write(
            &dup_gguf,
            br#"{"general.architecture":"llama","general.architecture":"qwen"}"#,
        )
        .unwrap();
        let err = run_verify_gguf(dup_gguf.to_str().unwrap())
            .expect_err("VerifyGguf deve rejeitar chave JSON duplicada");
        assert!(
            format!("{err:#}").contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em VerifyGguf, obtido: {err:#}"
        );

        let oversized_gguf = dir.join("oversized_gguf.json");
        let padding = " ".repeat(MAX_STANDARD_INPUT_BYTES);
        std::fs::write(
            &oversized_gguf,
            format!("{{\"general.architecture\":\"llama\"{padding}}}"),
        )
        .unwrap();
        let err = run_verify_gguf(oversized_gguf.to_str().unwrap())
            .expect_err("VerifyGguf deve rejeitar arquivo acima de MAX_STANDARD_INPUT_BYTES");
        assert!(
            format!("{err:#}").contains("exceeds limit"),
            "esperava erro de limite de leitura em VerifyGguf, obtido: {err:#}"
        );

        // 2. C2PA: baseline válido passa; chave duplicada e arquivo acima do limite falham fechado.
        let valid_c2pa = dir.join("valid_c2pa.json");
        std::fs::write(
            &valid_c2pa,
            br#"{"instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"sha256"}"#,
        )
        .unwrap();
        assert!(run_verify_c2pa(valid_c2pa.to_str().unwrap()).is_ok());

        let dup_c2pa = dir.join("dup_c2pa.json");
        std::fs::write(
            &dup_c2pa,
            br#"{"instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"Ed25519","alg":"sha256"}"#,
        )
        .unwrap();
        let err = run_verify_c2pa(dup_c2pa.to_str().unwrap())
            .expect_err("VerifyC2pa deve rejeitar chave JSON duplicada");
        assert!(
            format!("{err:#}").contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em VerifyC2pa, obtido: {err:#}"
        );

        let oversized_c2pa = dir.join("oversized_c2pa.json");
        std::fs::write(
            &oversized_c2pa,
            format!(
                "{{\"instanceID\":\"urn:uuid:1\",\"claim_generator_info\":[],\"signature\":\"sig\",\"created_assertions\":[],\"alg\":\"sha256\"{padding}}}"
            ),
        )
        .unwrap();
        let err = run_verify_c2pa(oversized_c2pa.to_str().unwrap())
            .expect_err("VerifyC2pa deve rejeitar arquivo acima de MAX_STANDARD_INPUT_BYTES");
        assert!(
            format!("{err:#}").contains("exceeds limit"),
            "esperava erro de limite de leitura em VerifyC2pa, obtido: {err:#}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_verify_quantum_envelope_accepts_valid_and_rejects_invalid_fail_closed() {
        assert!(Cli::try_parse_from([
            "arkhe-verify",
            "verify-quantum-envelope",
            "envelope.json",
            "--require-authority",
            "--independent-receipt",
            "receipt.json"
        ])
        .is_ok());

        let dir = std::env::temp_dir().join(format!(
            "arkhe-verify-quantum-envelope-cli-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let noisy_valid_json = r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": "2026-12-30T12:00:00Z",
  "circuit_hash": "dd3c9a0f5ca76638791446e5eaea7dd2ebe950aa662d7cc57e7402acb0a5f8aa",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_noisy",
  "noise_model_applied": true,
  "payload": {"counts_total": 2},
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146",
    "observational_payload_sha256": "3b42e3480ab52e3862685befe6fe60385666fc41c4155df96148165330150f9c",
    "signature_hex": "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-rf-aer-simulator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 7,
  "shots": 128
}"#;
        let valid_path = dir.join("noisy_valid.json");
        std::fs::write(&valid_path, noisy_valid_json).unwrap();

        let verdict = run_verify_quantum_envelope(valid_path.to_str().unwrap(), None, false, false)
            .expect("envelope local_aer_noisy válido deve passar");
        assert_eq!(verdict["status"], "verified");
        assert_eq!(verdict["execution_regime"], "local_aer_noisy");
        assert_eq!(verdict["authority_eligible"], false);
        assert_eq!(verdict["authority_proof_granted"], false);
        assert_eq!(
            verdict["payload_sha256"],
            "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146"
        );
        assert_eq!(
            verdict["observational_payload_sha256"],
            "3b42e3480ab52e3862685befe6fe60385666fc41c4155df96148165330150f9c"
        );

        // Barreira de autoridade sem recibo deve falhar fechado.
        let err = run_verify_quantum_envelope(valid_path.to_str().unwrap(), None, true, false)
            .expect_err("require_authority sem recibo independente deve falhar fechado");
        assert!(format!("{err:#}").contains("sem verificação independente"));

        // Com recibo independente vinculado ao payload_sha256 deve passar.
        let receipt_path = dir.join("receipt.json");
        std::fs::write(
            &receipt_path,
            r#"{"verifier_id":"arkhe-independent-verifier-cli","evidence_digest_sha256":"e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146"}"#,
        )
        .unwrap();
        let auth_verdict = run_verify_quantum_envelope(
            valid_path.to_str().unwrap(),
            Some(receipt_path.to_str().unwrap()),
            true,
            false,
        )
        .expect("recibo independente válido deve liberar authority_proof_granted");
        assert_eq!(auth_verdict["authority_proof_granted"], true);
        assert_eq!(
            auth_verdict["independent_verifier_id"],
            "arkhe-independent-verifier-cli"
        );

        // Caso negativo 1: authority_eligible=true rejeitado fail-closed.
        let mut auth_true: serde_json::Value = serde_json::from_str(noisy_valid_json).unwrap();
        auth_true.as_object_mut().unwrap().insert(
            "authority_eligible".to_string(),
            serde_json::Value::Bool(true),
        );
        let auth_true_path = dir.join("auth_true.json");
        std::fs::write(&auth_true_path, auth_true.to_string()).unwrap();
        let err = run_verify_quantum_envelope(auth_true_path.to_str().unwrap(), None, false, false)
            .expect_err("authority_eligible=true deve falhar fechado");
        assert!(format!("{err:#}").contains("authority_eligible deve ser estritamente false"));

        // Caso negativo 2: local_aer_noisy sem calibration_timestamp rejeitado fail-closed.
        let mut no_cal: serde_json::Value = serde_json::from_str(noisy_valid_json).unwrap();
        no_cal
            .as_object_mut()
            .unwrap()
            .insert("calibration_timestamp".to_string(), serde_json::Value::Null);
        let no_cal_path = dir.join("no_cal.json");
        std::fs::write(&no_cal_path, no_cal.to_string()).unwrap();
        let err = run_verify_quantum_envelope(no_cal_path.to_str().unwrap(), None, false, false)
            .expect_err("local_aer_noisy sem calibration_timestamp deve falhar fechado");
        assert!(format!("{err:#}").contains("calibration_timestamp obrigatório"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_verify_quantum_envelope_requires_bound_observational_payload() {
        assert!(Cli::try_parse_from([
            "arkhe-verify",
            "verify-quantum-envelope",
            "envelope.json",
            "--allow-legacy-unbound-payload",
        ])
        .is_ok());

        let dir = std::env::temp_dir().join(format!(
            "arkhe-verify-quantum-envelope-bound-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Envelope legado v1.0.0 sem observational_payload_sha256: rejeitado por padrão,
        // aceito apenas com --allow-legacy-unbound-payload.
        let legacy_json = r#"{
  "authority_eligible": false,
  "backend_name": "aer_simulator",
  "calibration_timestamp": "2026-12-30T12:00:00Z",
  "circuit_hash": "dd3c9a0f5ca76638791446e5eaea7dd2ebe950aa662d7cc57e7402acb0a5f8aa",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_noisy",
  "noise_model_applied": true,
  "payload": {"counts_total": 2},
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146",
    "signature_hex": "e3b424e23659a30bd19f1571f25d8904cb59863bcd0d4cecc0edbafe15733146",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-rf-aer-simulator"
  },
  "provider": "qiskit_aer_simulator",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 7,
  "shots": 128
}"#;
        let legacy_path = dir.join("legacy_unbound.json");
        std::fs::write(&legacy_path, legacy_json).unwrap();

        let err = run_verify_quantum_envelope(legacy_path.to_str().unwrap(), None, false, false)
            .expect_err("modo padrão do CLI deve exigir observational_payload_sha256");
        assert!(format!("{err:#}").contains("observational_payload_sha256 ausente"));

        let legacy_verdict =
            run_verify_quantum_envelope(legacy_path.to_str().unwrap(), None, false, true)
                .expect("opt-in --allow-legacy-unbound-payload deve aceitar envelope legado");
        assert_eq!(legacy_verdict["status"], "verified");
        assert_eq!(legacy_verdict["legacy_unbound_payload_allowed"], true);
        assert!(legacy_verdict["observational_payload_sha256"].is_null());

        // 2. Mutação em payload quando observational_payload_sha256 está presente falha fechado
        // mesmo se --allow-legacy-unbound-payload for passado.
        let mut bound_mutated: serde_json::Value = serde_json::from_str(legacy_json).unwrap();
        bound_mutated["provenance_signature"]
            .as_object_mut()
            .unwrap()
            .insert(
                "observational_payload_sha256".to_string(),
                serde_json::Value::String(
                    "3b42e3480ab52e3862685befe6fe60385666fc41c4155df96148165330150f9c".to_string(),
                ),
            );
        bound_mutated["payload"]
            .as_object_mut()
            .unwrap()
            .insert("fidelity".to_string(), serde_json::json!(0.999999));
        let mutated_path = dir.join("bound_mutated.json");
        std::fs::write(&mutated_path, bound_mutated.to_string()).unwrap();

        let err = run_verify_quantum_envelope(mutated_path.to_str().unwrap(), None, false, false)
            .expect_err("mutação de payload deve falhar fechado no CLI");
        assert!(format!("{err:#}").contains("observational_payload_sha256 divergente"));

        let err = run_verify_quantum_envelope(mutated_path.to_str().unwrap(), None, false, true)
            .expect_err("mutação de payload deve falhar fechado mesmo com flag legada");
        assert!(format!("{err:#}").contains("observational_payload_sha256 divergente"));

        // 3. Divergência de plasma_noise/density_perturb em local_aer_ideal falha fechado no CLI.
        let ideal_plasma_json = r#"{
  "authority_eligible": false,
  "backend_name": "statevector_sampler",
  "calibration_timestamp": null,
  "circuit_hash": "dd3c9a0f5ca76638791446e5eaea7dd2ebe950aa662d7cc57e7402acb0a5f8aa",
  "circuit_ir_format": "openqasm3",
  "execution_regime": "local_aer_ideal",
  "noise_model_applied": false,
  "payload": {"counts_total": 2, "density_perturb": 0.25, "plasma_noise": true},
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "33ee2efba53cc56931b4a81cc9fb58668f00bdb791f4a08ce27c35bdf0cf98a2",
    "signature_hex": "33ee2efba53cc56931b4a81cc9fb58668f00bdb791f4a08ce27c35bdf0cf98a2",
    "signed_at": "2026-12-30T12:00:00Z",
    "signer_id": "arkhe-rf-statevector-sampler"
  },
  "provider": "qiskit_statevector_sampler",
  "schema_version": "1.0.0",
  "sdk_version": "qiskit==2.6.3",
  "seed": 7,
  "shots": 128
}"#;
        let plasma_path = dir.join("ideal_plasma.json");
        std::fs::write(&plasma_path, ideal_plasma_json).unwrap();
        let err = run_verify_quantum_envelope(plasma_path.to_str().unwrap(), None, false, true)
            .expect_err("local_aer_ideal com plasma_noise=true deve falhar fechado no CLI");
        assert!(format!("{err:#}").contains("metadados de perturbação de plasma inválidos"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
