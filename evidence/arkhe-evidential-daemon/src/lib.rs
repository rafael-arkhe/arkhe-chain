#![forbid(unsafe_code)]
//! `arkhe-evidential-daemon`: daemon evidencial isolado fora do processo para `arkhe-wormgraph`.
//!
//! Mantém estrita separação entre o plano operacional e o plano evidencial:
//! - Envolve `arkhe_wormgraph::WormGraph` atrás de um socket Unix `0o600` autenticado via `SO_PEERCRED` (UID e PID).
//! - Assina todo recibo de commit com chave `ML-DSA-65` (FIPS 204) fixada sob contexto não vazio.
//! - Executa ancoragem verificada ANTES do commit no WAL, revertendo atomicamente em qualquer falha.

pub mod anchor;
pub mod crypto;
pub mod protocol;
pub mod server;
pub mod wal;

pub use anchor::{verify_anchor_proof, FileLedgerEvidenceAnchor};
pub use crypto::{
    keygen_ml_dsa_65_from_seed_hex, parse_ml_dsa_65_public_key_hex, MlDsa65DaemonSigner,
    PinnedMlDsa65Verifier,
};
pub use server::{
    serve_unix_socket, EvidentialDaemonClient, EvidentialDaemonEngine, DEFAULT_DRAIN_TIMEOUT,
    DEFAULT_IPC_READ_TIMEOUT,
};
pub use wal::SqliteEvidentialWal;

use arkhe_health::{
    heartbeat::{DaemonReadinessCheck, DaemonReadinessHandle},
    AsyncHealthCheck, ComponentStatus, HealthRegistry,
};
use std::sync::Arc;

/// Constrói o registro de prontidão do `arkhe-evidential-daemon` combinando o
/// [`DaemonReadinessHandle`] do socket Unix com a sonda assíncrona do WAL SQLite
/// (`EvidentialDaemonEngine::probe_storage_health`).
pub fn build_readiness_registry(
    readiness: Arc<DaemonReadinessHandle>,
    engine: Arc<EvidentialDaemonEngine>,
) -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-evidential-daemon")
            .with_check(DaemonReadinessCheck::new("evidential_socket", readiness))
            .with_check(AsyncHealthCheck::new("evidential_wal", move || {
                let engine = Arc::clone(&engine);
                async move { ComponentStatus::from_ready(engine.probe_storage_health().await.is_ok()) }
            })),
    )
}
