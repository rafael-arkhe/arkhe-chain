//! Binário dedicado `arkhe-ethercat-daemon` que executa o mestre EtherCAT
//! (`EtherCatMaster<EtherCrabRedundantRing>`) em thread dedicada de 1 kHz
//! e expõe IPC fail-closed sobre socket Unix restrito.

use arkhe_ethercat_bus::daemon::{DaemonConfig, EtherCatDaemonHandle};
use arkhe_ethercat_bus::ipc::DEFAULT_SOCKET_PATH;
use arkhe_ethercat_bus::NOMINAL_CYCLE_PERIOD_US;
use clap::Parser;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-ethercat-daemon",
    about = "Daemon RT EtherCAT (EtherCrab) com IPC fail-closed e watchdog STO"
)]
struct Cli {
    /// Caminho do socket Unix restrito (`IpcMediation::RestrictedUnixSocket`).
    #[arg(long)]
    socket_path: Option<PathBuf>,

    /// Interface Ethernet Linux primária do anel superior (`UpperBody`, ex.: eth0).
    #[arg(long)]
    primary_if: Option<String>,

    /// Interface Ethernet Linux secundária do anel superior (`UpperBody`, ex.: eth1).
    #[arg(long)]
    secondary_if: Option<String>,

    /// Interface Ethernet Linux primária do anel inferior (`LowerBody`, ex.: eth2).
    #[arg(long)]
    lower_primary_if: Option<String>,

    /// Interface Ethernet Linux secundária do anel inferior (`LowerBody`, ex.: eth3).
    #[arg(long)]
    lower_secondary_if: Option<String>,

    /// Chave pública Ed25519 (64 hex chars / 32 bytes) usada para verificar `BarrierQualification`.
    #[arg(long)]
    verifying_key_hex: Option<String>,

    /// UID esperado do processo cliente (verificado via SO_PEERCRED no Linux).
    #[arg(long)]
    expected_peer_uid: Option<u32>,

    /// Timeout do watchdog de heartbeat do cliente em milissegundos antes de acionar STO.
    #[arg(long)]
    watchdog_ms: Option<u64>,

    /// Período do ciclo PDO em microssegundos (padrão: 1000 µs = 1 kHz).
    #[arg(long, default_value_t = NOMINAL_CYCLE_PERIOD_US)]
    cycle_period_us: u64,

    /// Opt-in explícito para executar com `InMemoryRedundantRing` (inicia desenergizado; requer feature `dev-sim`).
    #[cfg(feature = "dev-sim")]
    #[arg(long, default_value_t = false)]
    simulate: bool,

    /// Desativa tentativa de escalonamento SCHED_FIFO na thread RT.
    #[arg(long, default_value_t = false)]
    no_realtime: bool,
}

fn parse_verifying_key(hex_str: &str) -> Result<[u8; 32], String> {
    let raw =
        hex::decode(hex_str.trim()).map_err(|e| format!("chave verificadora hex inválida: {e}"))?;
    if raw.len() != 32 {
        return Err(format!(
            "chave verificadora deve ter exatamente 32 bytes (recebido {})",
            raw.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    if key == [0u8; 32] {
        return Err("chave verificadora não pode ser toda zero".into());
    }
    Ok(key)
}

fn main() {
    let cli = Cli::parse();
    let verifying_key_hex = cli
        .verifying_key_hex
        .or_else(|| std::env::var("ARKHE_BARRIER_VERIFYING_KEY_HEX").ok())
        .unwrap_or_default();
    if verifying_key_hex.trim().is_empty() {
        eprintln!(
            "arkhe-ethercat-daemon: --verifying-key-hex ou ARKHE_BARRIER_VERIFYING_KEY_HEX é obrigatório"
        );
        std::process::exit(2);
    }
    let verifying_key = match parse_verifying_key(&verifying_key_hex) {
        Ok(k) => k,
        Err(err) => {
            eprintln!("arkhe-ethercat-daemon: {err}");
            std::process::exit(2);
        }
    };

    let socket_path = cli
        .socket_path
        .or_else(|| {
            std::env::var("ARKHE_ETHERCAT_SOCKET")
                .ok()
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let primary_interface = cli
        .primary_if
        .or_else(|| std::env::var("ARKHE_ETHERCAT_PRIMARY_IF").ok())
        .unwrap_or_else(|| "eth0".to_string());
    let secondary_interface = cli
        .secondary_if
        .or_else(|| std::env::var("ARKHE_ETHERCAT_SECONDARY_IF").ok())
        .unwrap_or_else(|| "eth1".to_string());
    let lower_primary_interface = cli
        .lower_primary_if
        .or_else(|| std::env::var("ARKHE_ETHERCAT_LOWER_PRIMARY_IF").ok())
        .unwrap_or_else(|| "eth2".to_string());
    let lower_secondary_interface = cli
        .lower_secondary_if
        .or_else(|| std::env::var("ARKHE_ETHERCAT_LOWER_SECONDARY_IF").ok())
        .unwrap_or_else(|| "eth3".to_string());
    let expected_peer_uid = cli.expected_peer_uid.or_else(|| {
        std::env::var("ARKHE_ETHERCAT_EXPECTED_PEER_UID")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
    });
    let watchdog_timeout_ms = cli
        .watchdog_ms
        .or_else(|| {
            std::env::var("ARKHE_ETHERCAT_WATCHDOG_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(250);

    #[cfg(feature = "dev-sim")]
    let simulate = cli.simulate;
    #[cfg(not(feature = "dev-sim"))]
    let simulate = false;

    let config = DaemonConfig {
        socket_path,
        expected_peer_uid,
        verifying_key,
        watchdog_timeout_ms,
        watchdog_active_stop_ms: arkhe_safety_core::WATCHDOG_ACTIVE_STOP_MS,
        watchdog_guided_falling_ms: arkhe_safety_core::WATCHDOG_GUIDED_FALLING_MS,
        watchdog_de_energized_ms: watchdog_timeout_ms
            .max(arkhe_safety_core::WATCHDOG_GUIDED_FALLING_MS),
        cycle_period_us: cli.cycle_period_us,
        simulate,
        primary_interface,
        secondary_interface,
        lower_primary_interface,
        lower_secondary_interface,
        realtime: !cli.no_realtime && !simulate,
    };

    let handle = match EtherCatDaemonHandle::spawn(config) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("arkhe-ethercat-daemon: falha ao iniciar: {err}");
            std::process::exit(1);
        }
    };

    let running = Arc::new(AtomicBool::new(true));
    let signal_flag = Arc::clone(&running);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime de sinais");

    rt.block_on(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        signal_flag.store(false, Ordering::SeqCst);
    });

    while running.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(50));
    }

    handle.shutdown();
}
