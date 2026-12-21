use anyhow::Result;
use arkhe_crm_bridge_cli::{
    salesforce::WriteIntent,
    storage::Store,
    v2::{self, Bundle, Event, Policy, Request},
    witness::FileCheckpointWitness,
};
use clap::{Parser, Subcommand};
use serde::de::DeserializeOwned;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

const WITNESS_ENV_VAR: &str = "ARKHE_CRM_WITNESS_PATH";
const ERR_WITNESS_REQUIRED: &str = "ERR_WITNESS_REQUIRED";

#[derive(Parser)]
#[command(about = "Signed CRM provenance bridge, protocol v2")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Producer signs the exact Salesforce SystemModstamp, without changing protocol v2.
    SignWrite {
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        expected_version: String,
        #[arg(long)]
        secret: PathBuf,
    },
    /// Verify a signed write intent; optionally emit a fresh sandbox approval payload.
    PrepareWrite {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        org_id: String,
        #[arg(long)]
        historical: bool,
    },
    /// Create a private key file exclusively; prints only its public key.
    Keygen {
        #[arg(long)]
        secret: PathBuf,
    },
    /// Producer-side signing of a versioned event.
    Sign {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        secret: PathBuf,
    },
    /// Authenticate, authorize and atomically persist an event and checkpoint.
    Anchor {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        secret: PathBuf,
        /// Caminho do arquivo de testemunha externa de checkpoint (ou variável ARKHE_CRM_WITNESS_PATH).
        #[arg(long, env = WITNESS_ENV_VAR, value_name = "PATH")]
        witness: Option<PathBuf>,
        /// Permite abrir o SQLite sem testemunha externa apenas em desenvolvimento local.
        #[arg(long)]
        allow_unwitnessed_dev: bool,
    },
    /// Offline verification using an independently distributed trust policy.
    Verify {
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        policy: PathBuf,
    },
    /// Recover a committed response after interrupted delivery.
    Export {
        #[arg(long)]
        event_id: String,
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        /// Caminho do arquivo de testemunha externa de checkpoint (ou variável ARKHE_CRM_WITNESS_PATH).
        #[arg(long, env = WITNESS_ENV_VAR, value_name = "PATH")]
        witness: Option<PathBuf>,
        /// Permite abrir o SQLite sem testemunha externa apenas em desenvolvimento local.
        #[arg(long)]
        allow_unwitnessed_dev: bool,
    },
}
fn read<T: DeserializeOwned>(path: PathBuf) -> Result<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn key(path: PathBuf) -> Result<ed25519_dalek::SigningKey> {
    v2::signing_key(&fs::read_to_string(path)?)
}
fn print<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
fn resolve_witness_path(cli_witness: Option<PathBuf>) -> Result<Option<PathBuf>> {
    if let Some(path) = cli_witness {
        anyhow::ensure!(
            !path.as_os_str().is_empty() && !path.to_string_lossy().trim().is_empty(),
            "FAIL_CLOSED ({ERR_WITNESS_REQUIRED}): caminho da testemunha externa (--witness) não pode ser vazio"
        );
        return Ok(Some(path));
    }
    match std::env::var_os(WITNESS_ENV_VAR) {
        Some(value) => {
            anyhow::ensure!(
                !value.is_empty() && !value.to_string_lossy().trim().is_empty(),
                "FAIL_CLOSED ({ERR_WITNESS_REQUIRED}): variável {WITNESS_ENV_VAR} não pode ser vazia"
            );
            Ok(Some(PathBuf::from(value)))
        }
        None => Ok(None),
    }
}
fn open_store_with_policy(
    database: &Path,
    witness_path: Option<PathBuf>,
    allow_unwitnessed: bool,
    command: &str,
) -> Result<Store> {
    match (resolve_witness_path(witness_path)?, allow_unwitnessed) {
        (Some(path), false) => {
            anyhow::ensure!(
                path != database,
                "FAIL_CLOSED: arquivo da testemunha externa deve ser independente do banco SQLite"
            );
            let witness = Arc::new(FileCheckpointWitness::new(path));
            Store::open_with_witness(database, witness)
        }
        (Some(_), true) => {
            anyhow::bail!(
                "FAIL_CLOSED: --allow-unwitnessed-dev não pode ser combinado com --witness ou {WITNESS_ENV_VAR}"
            );
        }
        (None, true) => {
            let warning = serde_json::json!({
                "level": "WARN",
                "code": "WARN_WITNESS_OMITTED",
                "command": command,
                "database": database.display().to_string(),
                "env": WITNESS_ENV_VAR,
                "message": "Executando em modo --allow-unwitnessed-dev sem testemunha externa (--witness / ARKHE_CRM_WITNESS_PATH); rollback completo do banco SQLite não será detectado."
            });
            eprintln!("{warning}");
            Store::open(database)
        }
        (None, false) => {
            anyhow::bail!(
                "FAIL_CLOSED ({ERR_WITNESS_REQUIRED}): --witness ou {WITNESS_ENV_VAR} é obrigatório em modo fail-closed (use --allow-unwitnessed-dev apenas em desenvolvimento local)"
            );
        }
    }
}
fn main() -> Result<()> {
    match Cli::parse().command {
        Command::SignWrite {
            proof,
            policy,
            expected_version,
            secret,
        } => {
            print(&WriteIntent::sign(
                read(proof)?,
                expected_version,
                &key(secret)?,
                &read(policy)?,
            )?)?;
        }
        Command::PrepareWrite {
            input,
            policy,
            org_id,
            historical,
        } => {
            let intent: WriteIntent = read(input)?;
            let policy: Policy = read(policy)?;
            intent.verify(&policy)?;
            anyhow::ensure!(
                intent.bundle.request.event.record.org_id == org_id,
                "wrong org"
            );
            if historical {
                // No approval is emitted on this path: expired evidence cannot authorize a write.
                println!("verified-historical");
            } else {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                print(&intent.approval(&policy, &org_id, now)?)?;
            }
        }
        Command::Keygen { secret } => {
            let mut bytes = [0u8; 32];
            getrandom::getrandom(&mut bytes)
                .map_err(|e| anyhow::anyhow!("OS randomness unavailable: {e}"))?;
            let key = ed25519_dalek::SigningKey::from_bytes(&bytes);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(secret)?;
            file.write_all(hex::encode(bytes).as_bytes())?;
            file.sync_all()?;
            println!("{}", v2::public_key(&key));
        }
        Command::Sign { input, secret } => {
            print(&Request::sign(read::<Event>(input)?, &key(secret)?)?)?
        }
        Command::Anchor {
            input,
            database,
            policy,
            secret,
            witness,
            allow_unwitnessed_dev,
        } => {
            let policy: Policy = read(policy)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let mut store =
                open_store_with_policy(&database, witness, allow_unwitnessed_dev, "anchor")?;
            print(&store.anchor(read(input)?, &policy, &key(secret)?, now)?)?;
        }
        Command::Verify { proof, policy } => {
            v2::verify(&read::<Bundle>(proof)?, &read::<Policy>(policy)?)?;
            println!("valid");
        }
        Command::Export {
            event_id,
            database,
            policy,
            witness,
            allow_unwitnessed_dev,
        } => {
            let store =
                open_store_with_policy(&database, witness, allow_unwitnessed_dev, "export")?;
            print(&store.export(&event_id, &read::<Policy>(policy)?)?)?;
        }
    }
    Ok(())
}
