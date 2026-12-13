//! Binário do serviço verificador constitucional e AGI isolado fora do processo.
//!
//! Mantém a chave privada Ed25519, o razão durável `CommittedFormalState` e o diário
//! durável de replay `INV-ARKHE-07` em um processo separado do `arkhe-runtime`.
#![deny(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_attestation_daemon::{
    serve_unix_socket, AttestationLedger, IsolatedAttestationService, PersistedFormalState,
    DEFAULT_WINDOW_SECS,
};
use arkhe_kernel::AttestedAgiState;
use clap::Parser;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-attestation-daemon",
    about = "Serviço verificador constitucional e AGI isolado fora do processo"
)]
struct Args {
    /// Caminho do Unix domain socket IPC.
    #[arg(long)]
    socket: PathBuf,
    /// Caminho do banco SQLite durável para CommittedFormalState e replay_journal.
    #[arg(long)]
    db_path: PathBuf,
    /// Caminho do arquivo da chave privada Ed25519 (32 bytes hex, permissão 0600).
    #[arg(long)]
    key_path: PathBuf,
    /// Janela temporal máxima (segundos) de validade dos tokens assinados.
    #[arg(long, default_value_t = DEFAULT_WINDOW_SECS)]
    window_secs: i64,
    /// Escopo inicial para semear o estado formal gênese caso o razão esteja vazio.
    #[arg(long, default_value = "default")]
    genesis_scope: String,
    /// Segurança gênese (em milionésimos).
    #[arg(long)]
    genesis_safety_e6: Option<u64>,
    /// Utilidade humana gênese (em milionésimos).
    #[arg(long)]
    genesis_utility_e6: Option<u64>,
    /// Capacidade gênese (em milionésimos).
    #[arg(long)]
    genesis_capability_e6: Option<u64>,
}

fn load_or_create_signing_key(path: &Path) -> Result<SigningKey, String> {
    if path.exists() {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("falha ao ler chave Ed25519 em '{}': {e}", path.display()))?;
        let bytes = hex::decode(raw.trim())
            .map_err(|e| format!("chave Ed25519 inválida em '{}': {e}", path.display()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "chave Ed25519 deve ter exatamente 32 bytes".to_string())?;
        return Ok(SigningKey::from_bytes(&arr));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("falha ao criar diretório '{}': {e}", parent.display()))?;
    }
    let key = SigningKey::generate(&mut OsRng);
    std::fs::write(path, hex::encode(key.to_bytes())).map_err(|e| {
        format!(
            "falha ao persistir chave Ed25519 em '{}': {e}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("falha ao aplicar permissão 0600 na chave: {e}"))?;
    }
    Ok(key)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let signing_key = load_or_create_signing_key(&args.key_path)?;
    let ledger = AttestationLedger::open(&args.db_path)?;
    if let (Some(safety_e6), Some(utility_e6), Some(capability_e6)) = (
        args.genesis_safety_e6,
        args.genesis_utility_e6,
        args.genesis_capability_e6,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
            .unwrap_or(0);
        let _ = ledger.seed_genesis_if_empty(
            &args.genesis_scope,
            PersistedFormalState {
                state: AttestedAgiState {
                    safety_e6,
                    utility_e6,
                    capability_e6,
                },
                violations: 0,
                committed_at: now,
            },
        )?;
    }

    let service = Arc::new(IsolatedAttestationService::new(
        signing_key,
        ledger,
        args.window_secs,
    ));
    let vk_hex = hex::encode(service.verifying_key().to_bytes());
    tracing::info!(
        socket = %args.socket.display(),
        verifying_key_hex = %vk_hex,
        "arkhe-attestation-daemon iniciado"
    );

    serve_unix_socket(&args.socket, service).await?;
    Ok(())
}
