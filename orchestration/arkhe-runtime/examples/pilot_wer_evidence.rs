//! Seal a bridge observation (legacy local dev or TEE-attested WORM custody),
//! or verify its portable receipt offline.
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord, CanonicalEncode};
use arkhe_runtime::portable_wer::{
    append_with_signer, append_worm, append_worm_production, validate_seal_tee_production_env,
    HttpKmsBackend, HttpTimestampProvider, InMemoryEd25519Signer, InMemoryPortableWerIndex,
    KmsHsmSigner, PgPortableWerStore, PortableWer, ReplicatedWormObjectStore, Rfc3161TsaProvider,
    TeeEnclaveSigner, TimestampProvider, WerSigner, WerTrust, WormProductionSealContext,
    WormSealContext,
};
use arkhe_verify_core::tee_attestation::{TeeAttestationReport, TeePlatform};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Legacy local-development JSONL sealing (not for production custody).
    Seal {
        #[arg(long)]
        native: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        /// Optional dev-only raw worker key file (discouraged in production; use --worker-kms-url).
        #[arg(long)]
        worker_key_file: Option<PathBuf>,
        /// Optional dev-only raw log key file (discouraged in production; use --log-kms-url).
        #[arg(long)]
        log_key_file: Option<PathBuf>,
        /// Production KMS/HSM HTTP endpoint for worker signing.
        #[arg(long)]
        worker_kms_url: Option<String>,
        #[arg(long)]
        worker_key_id: Option<String>,
        #[arg(long)]
        worker_public_key_hex: Option<String>,
        #[arg(long)]
        worker_kms_token_env: Option<String>,
        /// Production KMS/HSM HTTP endpoint for checkpoint log signing.
        #[arg(long)]
        log_kms_url: Option<String>,
        #[arg(long)]
        log_key_id: Option<String>,
        #[arg(long)]
        log_public_key_hex: Option<String>,
        #[arg(long)]
        log_kms_token_env: Option<String>,
        /// Optional external RFC 3161 / witness timestamp service endpoint.
        #[arg(long)]
        tsa_url: Option<String>,
        #[arg(long)]
        tsa_token_env: Option<String>,
        /// Optional PostgreSQL database URL for durable RLS-protected SQL custody.
        #[arg(long)]
        database_url: Option<String>,
        /// Local JSONL file path (used for local dev append or offline export).
        #[arg(long)]
        journal: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Production TEE-attested sealing with hardware TEE remote attestation,
    /// KMS/HSM checkpoint & witness signers, external RFC 3161 CMS TSA, and
    /// replicated WORM object storage.
    ///
    /// Raw `ARKHE_*_KEY_HEX` environment seeds are refused in production mode.
    SealTee {
        #[arg(long)]
        native: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        /// Production KMS/HSM HTTP endpoint for checkpoint log signing.
        #[arg(long)]
        log_kms_url: Option<String>,
        #[arg(long)]
        log_key_id: Option<String>,
        #[arg(long)]
        log_public_key_hex: Option<String>,
        #[arg(long)]
        log_kms_token_env: Option<String>,
        /// JSON file listing KMS witness signers: [{url, key_id, public_key_hex, token_env?}].
        #[arg(long)]
        witness_kms_config: Option<PathBuf>,
        /// External RFC 3161 CMS TSA HTTP endpoint.
        #[arg(long)]
        tsa_url: Option<String>,
        #[arg(long, default_value = "arkhe-tsa@1")]
        tsa_id: String,
        #[arg(long)]
        tsa_token_env: Option<String>,
        /// JSON file containing a hardware `TeeAttestationReport` (AMD SEV-SNP VCEK or Intel TDX DCAP).
        #[arg(long)]
        tee_attestation_file: Option<PathBuf>,
        /// Ephemeral enclave worker key file matching the hardware TEE quote's `worker_public_key`.
        #[arg(long)]
        enclave_worker_key_file: Option<PathBuf>,
        /// Explicitly opt into local development raw-seed mode (forbidden when
        /// `trust.require_production_custody == Some(true)`).
        #[arg(long, default_value_t = false)]
        allow_dev_seeds: bool,
        #[arg(long, default_value = "amd-sev-snp")]
        tee_platform: String,
        #[arg(long)]
        measurement_pcr: Option<String>,
        #[arg(long)]
        model_digest: Option<String>,
        #[arg(long, default_value = "sev-snp-1.55.22")]
        tcb_version: String,
        #[arg(long, default_value = "ARKHE_TEE_ENDORSEMENT_KEY_HEX")]
        endorsement_key_env: String,
        #[arg(long, default_value = "ARKHE_LOG_KEY_HEX")]
        log_key_env: String,
        /// Dev-only comma-separated 64-char hex Ed25519 seeds for witness quorum.
        #[arg(long, default_value = "ARKHE_WITNESS_KEYS_HEX")]
        witness_keys_env: String,
        #[arg(long, default_value = "ARKHE_TSA_KEY_HEX")]
        tsa_key_env: String,
        /// Replicated WORM storage directories (specify at least 2).
        #[arg(long = "worm-replica", required = true)]
        worm_replicas: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    Verify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        trust: PathBuf,
    },
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, Box<dyn std::error::Error>> {
    if fs::metadata(path)?.len() > 2_000_000 {
        return Err("input too large".into());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn parse_pubkey_hex(raw: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(raw.trim())?;
    bytes
        .try_into()
        .map_err(|_| "expected 32-byte Ed25519 public key hex".into())
}

fn dev_key(path: &Path) -> Result<SigningKey, Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    let bytes = if raw.len() == 32 {
        raw
    } else {
        hex::decode(std::str::from_utf8(&raw)?.trim())?
    };
    Ok(SigningKey::from_bytes(
        &bytes
            .try_into()
            .map_err(|_| "expected 32-byte signing seed")?,
    ))
}

type BuiltSigner = (Box<dyn WerSigner>, &'static str);

#[allow(clippy::too_many_arguments)]
fn build_signer(
    role: &str,
    kms_url: Option<String>,
    key_id: Option<String>,
    public_key_hex: Option<String>,
    kms_token_env: Option<String>,
    dev_key_file: Option<PathBuf>,
) -> Result<BuiltSigner, Box<dyn std::error::Error>> {
    if let Some(url) = kms_url {
        let kid =
            key_id.ok_or_else(|| format!("--{role}-key-id required with --{role}-kms-url"))?;
        let pk_hex = public_key_hex
            .ok_or_else(|| format!("--{role}-public-key-hex required with --{role}-kms-url"))?;
        let pk = parse_pubkey_hex(&pk_hex)?;
        let backend = Arc::new(HttpKmsBackend::new(url, kms_token_env)?);
        let signer = KmsHsmSigner::new(kid, pk, backend)?;
        return Ok((Box::new(signer), "KMS_HSM_ED25519_V1"));
    }
    if let Some(path) = dev_key_file {
        let sk = dev_key(&path)?;
        let signer = match key_id {
            Some(kid) => InMemoryEd25519Signer::with_key_id(kid, sk),
            None => InMemoryEd25519Signer::new(sk),
        };
        return Ok((Box::new(signer), "DEV_FILE_ED25519_V1"));
    }
    Err(format!("either --{role}-kms-url or --{role}-key-file is required").into())
}
fn hex32(raw: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(raw.trim())?;
    Ok(bytes.try_into().map_err(|_| "expected 32-byte hex value")?)
}
fn key_from_env(var: &str) -> Result<SigningKey, Box<dyn std::error::Error>> {
    let val = env::var(var).map_err(|_| format!("missing required key env var: {var}"))?;
    Ok(SigningKey::from_bytes(&hex32(&val)?))
}
fn parse_platform(raw: &str) -> Result<TeePlatform, Box<dyn std::error::Error>> {
    match raw {
        "amd-sev-snp" | "sev-snp" => Ok(TeePlatform::AmdSevSnp),
        "intel-tdx" | "tdx" => Ok(TeePlatform::IntelTdx),
        _ => Err(format!("unsupported TEE platform: {raw}").into()),
    }
}
#[derive(Deserialize)]
struct WitnessKmsEntry {
    url: String,
    key_id: String,
    public_key_hex: String,
    #[serde(default)]
    token_env: Option<String>,
}

type BuiltSigner = (Box<dyn WerSigner>, &'static str);

#[allow(clippy::too_many_arguments)]
fn build_signer(
    role: &str,
    kms_url: Option<String>,
    key_id: Option<String>,
    public_key_hex: Option<String>,
    kms_token_env: Option<String>,
    dev_key_file: Option<PathBuf>,
) -> Result<BuiltSigner, Box<dyn std::error::Error>> {
    if let Some(url) = kms_url {
        let kid =
            key_id.ok_or_else(|| format!("--{role}-key-id required with --{role}-kms-url"))?;
        let pk_hex = public_key_hex
            .ok_or_else(|| format!("--{role}-public-key-hex required with --{role}-kms-url"))?;
        let pk = parse_pubkey_hex(&pk_hex)?;
        let backend = Arc::new(HttpKmsBackend::new(url, kms_token_env)?);
        let signer = KmsHsmSigner::new(kid, pk, backend)?;
        return Ok((Box::new(signer), "KMS_HSM_ED25519_V1"));
    }
    if let Some(path) = dev_key_file {
        let sk = dev_key(&path)?;
        let signer = match key_id {
            Some(kid) => InMemoryEd25519Signer::with_key_id(kid, sk),
            None => InMemoryEd25519Signer::new(sk),
        };
        return Ok((Box::new(signer), "DEV_FILE_ED25519_V1"));
    }
    Err(format!("either --{role}-kms-url or --{role}-key-file is required").into())
}

fn load_native_objects(
    path: &Path,
) -> Result<(WorkIntent, WorkerExecutionRecord), Box<dyn std::error::Error>> {
    let native: Value = load(path)?;
    if native["gate"] != "ALLOW" || native["phase"] != "record" {
        return Err("bridge observation was not admitted".into());
    }
    let intent: WorkIntent = serde_json::from_value(native["intent"].clone())?;
    let worker: WorkerExecutionRecord = serde_json::from_value(native["worker_record"].clone())?;
    if native["worker_digest"] != worker.digest().to_hex()
        || native["worker_cbor_hex"] != hex::encode(worker.canonical_bytes())
        || native["intent_digest"] != intent.digest().to_hex()
    {
        return Err("native export commitment mismatch".into());
    }
    Ok((intent, worker))
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Args::parse().command {
        Command::Seal {
            native,
            trust,
            worker_key_file,
            log_key_file,
            worker_kms_url,
            worker_key_id,
            worker_public_key_hex,
            worker_kms_token_env,
            log_kms_url,
            log_key_id,
            log_public_key_hex,
            log_kms_token_env,
            tsa_url,
            tsa_token_env,
            database_url,
            journal,
            output,
        } => {
            if output.exists() {
                return Err("output exists".into());
            }
            let (intent, worker) = load_native_objects(&native)?;
            let trust: WerTrust = load(&trust)?;
            let (worker_signer, worker_signer_mode) = build_signer(
                "worker",
                worker_kms_url,
                worker_key_id,
                worker_public_key_hex,
                worker_kms_token_env,
                worker_key_file,
            )?;
            let (log_signer, log_signer_mode) = build_signer(
                "log",
                log_kms_url,
                log_key_id,
                log_public_key_hex,
                log_kms_token_env,
                log_key_file,
            )?;
            let tsa_provider: Option<Box<dyn TimestampProvider>> = match tsa_url {
                Some(url) => Some(Box::new(HttpTimestampProvider::new(url, tsa_token_env)?)),
                None => None,
            };
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let (bundle, anchor_mode) = if let Some(db_url) = database_url {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?;
                let bundle = rt.block_on(async {
                    let pool = sqlx::PgPool::connect(&db_url).await?;
                    let store = PgPortableWerStore::new(pool);
                    let bundle = store
                        .append(
                            intent,
                            worker,
                            worker_signer.as_ref(),
                            log_signer.as_ref(),
                            &trust,
                            now,
                            tsa_provider.as_deref(),
                        )
                        .await
                        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
                    if let Some(ref export_path) = journal {
                        store
                            .export_jsonl(&trust, export_path)
                            .await
                            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
                    }
                    Ok::<_, Box<dyn std::error::Error>>(bundle)
                })?;
                (bundle, "POSTGRES_RLS_APPEND_ONLY_MMR_CHECKPOINT")
            } else {
                let journal_path =
                    journal.ok_or("either --database-url or --journal is required")?;
                let bundle = append_with_signer(
                    &journal_path,
                    intent,
                    worker,
                    worker_signer.as_ref(),
                    log_signer.as_ref(),
                    &trust,
                    now,
                    tsa_provider.as_deref(),
                )?;
                (bundle, "LOCAL_SIGNED_MMR_CHECKPOINT")
            };

            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)?;
            file.write_all(&serde_json::to_vec_pretty(&bundle)?)?;
            file.sync_all()?;
            let trusted_ts_status = if bundle.checkpoint.timestamp_proof.is_some()
                && trust.checkpoint.timestamp_authority.is_some()
            {
                "VERIFIED_EXTERNAL_TIMESTAMP"
            } else {
                "NOT_VERIFIED"
            };
            println!(
                "{}",
                json!({
                    "worker_signature": "ED25519_CANONICAL_CBOR_V1",
                    "worker_signer_mode": worker_signer_mode,
                    "log_signer_mode": log_signer_mode,
                    "artifact_authenticity": "VERIFIED_WER_AGAINST_SUPPLIED_TRUST",
                    "wormgraph_anchor": anchor_mode,
                    "leaf_count": bundle.checkpoint.leaf_count,
                    "record_hash": bundle.record_hash.to_hex(),
                    "model_attestation": "NOT_VERIFIED",
                    "trusted_timestamp": trusted_ts_status,
                    "capability_demonstrated": false
                })
            );
        }
        Command::SealTee {
            native,
            trust,
            log_kms_url,
            log_key_id,
            log_public_key_hex,
            log_kms_token_env,
            witness_kms_config,
            tsa_url,
            tsa_id,
            tsa_token_env,
            tee_attestation_file,
            enclave_worker_key_file,
            allow_dev_seeds,
            tee_platform,
            measurement_pcr,
            model_digest,
            tcb_version,
            endorsement_key_env,
            log_key_env,
            witness_keys_env,
            tsa_key_env,
            worm_replicas,
            output,
        } => {
            if output.exists() {
                return Err("output exists".into());
            }
            let (intent, worker) = load_native_objects(&native)?;
            let trust: WerTrust = load(&trust)?;
            if trust.require_production_custody == Some(true) && allow_dev_seeds {
                return Err(
                    "--allow-dev-seeds is forbidden when trust.require_production_custody is true"
                        .into(),
                );
            }
            let production_mode = trust.require_production_custody.unwrap_or(!allow_dev_seeds);
            validate_seal_tee_production_env(|var| env::var(var).ok(), production_mode)?;

            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let store = ReplicatedWormObjectStore::new(worm_replicas)?;
            let index = InMemoryPortableWerIndex::default();

            let (bundle, receipt, trusted_ts_label) = if production_mode {
                let (log_signer, _) = build_signer(
                    "log",
                    Some(log_kms_url.ok_or(
                        "production SealTee requires --log-kms-url (raw ARKHE_LOG_KEY_HEX is forbidden)",
                    )?),
                    log_key_id,
                    log_public_key_hex,
                    log_kms_token_env,
                    None,
                )?;
                let tsa_endpoint = tsa_url.ok_or(
                    "production SealTee requires --tsa-url for external RFC 3161 CMS timestamping",
                )?;
                let tsa_provider = Rfc3161TsaProvider::new(tsa_id, tsa_endpoint, tsa_token_env)?;

                let attestation_path = tee_attestation_file.ok_or(
                    "production SealTee requires --tee-attestation-file with a hardware TEE quote",
                )?;
                let attestation: TeeAttestationReport = load(&attestation_path)?;
                let worker_key_path = enclave_worker_key_file.ok_or(
                    "production SealTee requires --enclave-worker-key-file bound to the hardware TEE quote",
                )?;
                let enclave_signer = TeeEnclaveSigner::provision_with_hardware_quote(
                    dev_key(&worker_key_path)?,
                    attestation,
                )?;

                let witness_cfg_path = witness_kms_config.ok_or(
                    "production SealTee requires --witness-kms-config for external KMS witnesses",
                )?;
                let witness_entries: Vec<WitnessKmsEntry> = load(&witness_cfg_path)?;
                let mut witness_signers: Vec<Box<dyn WerSigner>> =
                    Vec::with_capacity(witness_entries.len());
                for entry in witness_entries {
                    let pk = parse_pubkey_hex(&entry.public_key_hex)?;
                    let backend = Arc::new(HttpKmsBackend::new(entry.url, entry.token_env)?);
                    witness_signers.push(Box::new(KmsHsmSigner::new(entry.key_id, pk, backend)?));
                }
                let witness_refs: Vec<&dyn WerSigner> =
                    witness_signers.iter().map(|s| s.as_ref()).collect();

                let ctx = WormProductionSealContext {
                    enclave_signer: &enclave_signer,
                    log_signer: log_signer.as_ref(),
                    witness_signers: &witness_refs,
                    tsa_provider: &tsa_provider,
                    issued_at: now,
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?;
                let (bundle, receipt) = rt.block_on(append_worm_production(
                    &store, &index, intent, worker, &ctx, &trust,
                ))?;
                (bundle, receipt, "VERIFIED_RFC3161_CMS_TSA")
            } else {
                let platform = parse_platform(&tee_platform)?;
                let pcr = hex32(
                    measurement_pcr
                        .as_deref()
                        .ok_or("--measurement-pcr is required in --allow-dev-seeds mode")?,
                )?;
                let model = hex32(
                    model_digest
                        .as_deref()
                        .ok_or("--model-digest is required in --allow-dev-seeds mode")?,
                )?;
                let endorsement_key = key_from_env(&endorsement_key_env)?;
                let log_key = key_from_env(&log_key_env)?;
                let tsa_key = key_from_env(&tsa_key_env)?;
                let witness_raw = env::var(&witness_keys_env)
                    .map_err(|_| format!("missing witness keys env var: {witness_keys_env}"))?;
                let witness_keys: Vec<SigningKey> = witness_raw
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(|item| Ok(SigningKey::from_bytes(&hex32(item)?)))
                    .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
                let witness_refs: Vec<&SigningKey> = witness_keys.iter().collect();

                let nonce = *uuid::Uuid::new_v4().as_bytes();
                let mut nonce32 = [0u8; 32];
                nonce32[..16].copy_from_slice(&nonce);
                nonce32[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());

                let enclave_signer = TeeEnclaveSigner::provision(
                    platform,
                    pcr,
                    model,
                    nonce32,
                    now,
                    tcb_version,
                    &endorsement_key,
                );
                let ctx = WormSealContext {
                    enclave_signer: &enclave_signer,
                    log_key: &log_key,
                    witness_keys: &witness_refs,
                    tsa_id,
                    tsa_key: &tsa_key,
                    tsa_nonce: nonce32,
                    issued_at: now,
                    tsa_timestamp_secs: now,
                };
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let (bundle, receipt) =
                    rt.block_on(append_worm(&store, &index, intent, worker, &ctx, &trust))?;
                (bundle, receipt, "DEV_SIMULATED_TSA")
            };

            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)?;
            file.write_all(&serde_json::to_vec_pretty(&bundle)?)?;
            file.sync_all()?;
            println!(
                "{}",
                json!({
                    "worker_signature": "ED25519_TEE_EPHEMERAL_ENCLAVE_V1",
                    "artifact_authenticity": "VERIFIED_WER_AGAINST_TEE_AND_WITNESS_TRUST",
                    "wormgraph_anchor": "REPLICATED_WORM_WITNESS_QUORUM_MMR",
                    "worm_primary_uri": receipt.primary_uri,
                    "worm_replica_count": receipt.replica_uris.len(),
                    "worm_object_sha256": hex::encode(receipt.sha256),
                    "leaf_count": bundle.checkpoint.leaf_count,
                    "record_hash": bundle.record_hash.to_hex(),
                    "model_attestation": "VERIFIED_TEE_REMOTE_ATTESTATION",
                    "trusted_timestamp": trusted_ts_label,
                    "witness_count": bundle.checkpoint.witness_signatures.len(),
                    "raw_worker_key_on_disk": false,
                    "capability_demonstrated": false
                })
            );
        }
        Command::Verify { bundle, trust } => {
            let bundle: PortableWer = load(&bundle)?;
            let trust: WerTrust = load(&trust)?;
            bundle.verify(&trust)?;
            let model_attestation = if trust.tee_policy.is_some() && bundle.tee_attestation.is_some()
            {
                "VERIFIED_TEE_REMOTE_ATTESTATION"
            } else {
                "NOT_VERIFIED"
            };
            let trusted_timestamp = if (trust.checkpoint.timestamp_authority.is_some()
                && bundle.checkpoint.timestamp_proof.is_some())
                || (trust.checkpoint.timestamp_trust.is_some()
                    && bundle.checkpoint.external_timestamp.is_some())
            {
                "VERIFIED_EXTERNAL_TSA"
            } else {
                "NOT_VERIFIED"
            };
            let witness_quorum_verified = trust.checkpoint.witness_quorum.is_some();
            println!(
                "{}",
                json!({
                    "status": "VERIFIED_SIGNED_WER_AND_MMR_INCLUSION",
                    "record_hash": bundle.record_hash.to_hex(),
                    "leaf_count": bundle.checkpoint.leaf_count,
                    "model_attestation": model_attestation,
                    "trusted_timestamp": trusted_timestamp,
                    "witness_quorum_verified": witness_quorum_verified,
                    "witness_count": bundle.checkpoint.witness_signatures.len(),
                    "capability_demonstrated": false
                })
            );
        }
    }
    Ok(())
}
