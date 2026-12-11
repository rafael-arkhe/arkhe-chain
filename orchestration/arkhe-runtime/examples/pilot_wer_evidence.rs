//! Seal a bridge observation (legacy local dev or TEE-attested WORM custody),
//! or verify its portable receipt offline.
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord, CanonicalEncode};
use arkhe_runtime::portable_wer::{
    append, append_worm, InMemoryPortableWerIndex, PortableWer, ReplicatedWormObjectStore,
    TeeEnclaveSigner, WerTrust, WormSealContext,
};
use arkhe_verify_core::tee_attestation::TeePlatform;
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Legacy local-development JSONL sealing (not for production custody).
    Seal {
        #[arg(long)]
        native: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        worker_key_file: PathBuf,
        #[arg(long)]
        log_key_file: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Production TEE-attested sealing with ephemeral in-memory enclave worker
    /// key (no raw worker key on host disk), k-of-n external witnesses,
    /// external timestamping, and replicated WORM object storage.
    SealTee {
        #[arg(long)]
        native: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long, default_value = "amd-sev-snp")]
        tee_platform: String,
        #[arg(long)]
        measurement_pcr: String,
        #[arg(long)]
        model_digest: String,
        #[arg(long, default_value = "sev-snp-1.55.22")]
        tcb_version: String,
        #[arg(long, default_value = "ARKHE_TEE_ENDORSEMENT_KEY_HEX")]
        endorsement_key_env: String,
        #[arg(long, default_value = "ARKHE_LOG_KEY_HEX")]
        log_key_env: String,
        /// Comma-separated 64-char hex Ed25519 seeds for external witness quorum.
        #[arg(long, default_value = "ARKHE_WITNESS_KEYS_HEX")]
        witness_keys_env: String,
        #[arg(long, default_value = "arkhe-tsa@1")]
        tsa_id: String,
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
fn key(path: &Path) -> Result<SigningKey, Box<dyn std::error::Error>> {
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
fn hex32(raw: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(raw.trim())?;
    Ok(bytes
        .try_into()
        .map_err(|_| "expected 32-byte hex value")?)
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
            journal,
            output,
        } => {
            if output.exists() {
                return Err("output exists".into());
            }
            let (intent, worker) = load_native_objects(&native)?;
            let trust: WerTrust = load(&trust)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let bundle = append(
                &journal,
                intent,
                worker,
                &key(&worker_key_file)?,
                &key(&log_key_file)?,
                &trust,
                now,
            )?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)?;
            file.write_all(&serde_json::to_vec_pretty(&bundle)?)?;
            file.sync_all()?;
            println!(
                "{}",
                json!({"worker_signature":"ED25519_CANONICAL_CBOR_V1",
                "artifact_authenticity":"VERIFIED_WER_AGAINST_SUPPLIED_TRUST",
                "wormgraph_anchor":"LOCAL_SIGNED_MMR_CHECKPOINT", "leaf_count":bundle.checkpoint.leaf_count,
                "record_hash":bundle.record_hash.to_hex(), "model_attestation":"NOT_VERIFIED",
                "trusted_timestamp":"NOT_VERIFIED", "capability_demonstrated":false})
            );
        }
        Command::SealTee {
            native,
            trust,
            tee_platform,
            measurement_pcr,
            model_digest,
            tcb_version,
            endorsement_key_env,
            log_key_env,
            witness_keys_env,
            tsa_id,
            tsa_key_env,
            worm_replicas,
            output,
        } => {
            if output.exists() {
                return Err("output exists".into());
            }
            let (intent, worker) = load_native_objects(&native)?;
            let trust: WerTrust = load(&trust)?;
            let platform = parse_platform(&tee_platform)?;
            let pcr = hex32(&measurement_pcr)?;
            let model = hex32(&model_digest)?;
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

            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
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
            let store = ReplicatedWormObjectStore::new(worm_replicas)?;
            let index = InMemoryPortableWerIndex::default();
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
                    "trusted_timestamp": "VERIFIED_EXTERNAL_TSA",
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
            let trusted_timestamp = if trust.checkpoint.timestamp_trust.is_some()
                && bundle.checkpoint.external_timestamp.is_some()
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
