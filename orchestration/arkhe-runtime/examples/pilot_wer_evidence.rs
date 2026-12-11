//! Seal a bridge observation via KMS/HSM or dev signer into PostgreSQL or local JSONL,
//! attach an optional external RFC 3161/witness timestamp, or verify a portable receipt offline.
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord, CanonicalEncode};
use arkhe_runtime::portable_wer::{
    append_with_signer, HttpKmsBackend, HttpTimestampProvider, InMemoryEd25519Signer, KmsHsmSigner,
    PgPortableWerStore, PortableWer, TimestampProvider, WerSigner, WerTrust,
};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::{
    fs,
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
            let native: Value = load(&native)?;
            if native["gate"] != "ALLOW" || native["phase"] != "record" {
                return Err("bridge observation was not admitted".into());
            }
            let intent: WorkIntent = serde_json::from_value(native["intent"].clone())?;
            let worker: WorkerExecutionRecord =
                serde_json::from_value(native["worker_record"].clone())?;
            if native["worker_digest"] != worker.digest().to_hex()
                || native["worker_cbor_hex"] != hex::encode(worker.canonical_bytes())
                || native["intent_digest"] != intent.digest().to_hex()
            {
                return Err("native export commitment mismatch".into());
            }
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
        Command::Verify { bundle, trust } => {
            let bundle: PortableWer = load(&bundle)?;
            let trust: WerTrust = load(&trust)?;
            bundle.verify(&trust)?;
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
                    "status": "VERIFIED_SIGNED_WER_AND_MMR_INCLUSION",
                    "record_hash": bundle.record_hash.to_hex(),
                    "leaf_count": bundle.checkpoint.leaf_count,
                    "model_attestation": "NOT_VERIFIED",
                    "trusted_timestamp": trusted_ts_status,
                    "capability_demonstrated": false
                })
            );
        }
    }
    Ok(())
}
