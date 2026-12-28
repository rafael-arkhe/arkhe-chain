//! Monitoramento de saúde do `hyperspace-node` com `arkhe-health`, `HeartbeatLease`
//! e servidor HTTP administrativo em loopback (`/healthz` e `/readyz`).

use crate::consensus::MysticetiConsensusEngine;
use arkhe_health::heartbeat::{HeartbeatCheck, HeartbeatLease};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

/// Janela padrão de expiração do lease de batimento do loop de aceite TCP.
pub const DEFAULT_HEARTBEAT_MAX_AGE: Duration = Duration::from_secs(15);

/// Monitor de saúde e prontidão do `hyperspace-node` apoiado por [`HealthRegistry`] e [`HeartbeatLease`].
#[derive(Clone)]
pub struct HyperspaceHealthMonitor {
    listener_ready: Arc<AtomicBool>,
    accept_loop_lease: Arc<HeartbeatLease>,
    heartbeat_interval: Duration,
    registry: Arc<HealthRegistry>,
}

/// Guarda RAII que marca o loop de aceite como indisponível ao sair, falhar ou ser abortado.
pub struct AcceptLoopExitGuard {
    listener_ready: Arc<AtomicBool>,
    accept_loop_lease: Arc<HeartbeatLease>,
}

impl Drop for AcceptLoopExitGuard {
    fn drop(&mut self) {
        self.listener_ready.store(false, Ordering::SeqCst);
        self.accept_loop_lease.mark_unhealthy();
    }
}

impl HyperspaceHealthMonitor {
    /// Cria o monitor de saúde com a janela padrão de batimento (`15s`).
    pub fn new(engine: &MysticetiConsensusEngine) -> Self {
        Self::with_heartbeat_max_age(engine, DEFAULT_HEARTBEAT_MAX_AGE)
    }

    /// Cria o monitor de saúde com uma janela customizada de expiração do lease de batimento.
    pub fn with_heartbeat_max_age(engine: &MysticetiConsensusEngine, max_age: Duration) -> Self {
        let listener_ready = Arc::new(AtomicBool::new(false));
        let accept_loop_lease = HeartbeatLease::new_pending(max_age);
        let heartbeat_interval = (max_age / 3).max(Duration::from_millis(10));

        let listener_flag = Arc::clone(&listener_ready);
        let dag_engine = engine.clone();
        let replay_engine = engine.clone();
        let store_engine = engine.clone();
        let locks_engine = engine.clone();

        let registry = Arc::new(
            HealthRegistry::new("hyperspace-node")
                .with_check(SyncHealthCheck::new("listener", move || {
                    listener_flag.load(Ordering::SeqCst)
                }))
                .with_check(HeartbeatCheck::new(
                    "accept_loop",
                    Arc::clone(&accept_loop_lease),
                ))
                .with_check(SyncHealthCheck::new("dag_state", move || {
                    dag_engine.is_dag_healthy()
                }))
                .with_check(SyncHealthCheck::new("replay_guard", move || {
                    replay_engine.is_replay_guard_healthy()
                }))
                // Verifica o estado atômico de saúde do `state_store` atualizado pelo writer
                // sem disputar o mutex de escrita SQLite com `SELECT 1` síncrono no worker Tokio.
                .with_check(SyncHealthCheck::new("state_store", move || {
                    store_engine.is_state_store_healthy()
                }))
                .with_check(SyncHealthCheck::new("consensus_locks", move || {
                    locks_engine.is_consensus_locks_healthy()
                })),
        );

        Self {
            listener_ready,
            accept_loop_lease,
            heartbeat_interval,
            registry,
        }
    }

    /// Retorna o [`HealthRegistry`] compartilhado do `hyperspace-node`.
    pub fn registry(&self) -> Arc<HealthRegistry> {
        Arc::clone(&self.registry)
    }

    /// Atualiza o estado de prontidão do listener TCP.
    pub fn set_listener_ready(&self, ready: bool) {
        self.listener_ready.store(ready, Ordering::SeqCst);
    }

    /// Registra um batimento bem-sucedido do loop de aceite TCP.
    pub fn beat(&self) {
        self.accept_loop_lease.beat();
    }

    /// Marca imediatamente o loop de aceite e o listener como indisponíveis.
    pub fn mark_unhealthy(&self) {
        self.listener_ready.store(false, Ordering::SeqCst);
        self.accept_loop_lease.mark_unhealthy();
    }

    /// Retorna o intervalo recomendado para batimentos periódicos do loop de aceite.
    pub fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
    }

    /// Retorna referência compartilhada ao [`HeartbeatLease`] do loop de aceite.
    pub fn heartbeat_lease(&self) -> Arc<HeartbeatLease> {
        Arc::clone(&self.accept_loop_lease)
    }

    /// Cria um guarda RAII que marca o loop de aceite como indisponível ao ser descartado.
    pub fn loop_exit_guard(&self) -> AcceptLoopExitGuard {
        AcceptLoopExitGuard {
            listener_ready: Arc::clone(&self.listener_ready),
            accept_loop_lease: Arc::clone(&self.accept_loop_lease),
        }
    }
}

/// Inicia o servidor HTTP administrativo em loopback servindo `/healthz`, `/readyz` e `/metrics`.
/// Rejeita endereços que não sejam loopback (`InvalidInput`).
pub async fn spawn_loopback_health_server(
    bind_addr: SocketAddr,
    registry: Arc<HealthRegistry>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let app = arkhe_observability::instrument_router(
        arkhe_health::axum::router(registry),
        "hyperspace-node",
    );
    arkhe_health::axum::spawn_loopback_router(bind_addr, app).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn get_probe(addr: SocketAddr, path: &str) -> (u16, serde_json::Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn readyz_reflects_startup_steady_state_and_shutdown() {
        let engine = MysticetiConsensusEngine::new("node-health-test".into());
        let monitor =
            HyperspaceHealthMonitor::with_heartbeat_max_age(&engine, Duration::from_millis(200));
        let (health_addr, health_handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
                .await
                .unwrap();

        // 1. Before listener binding: /healthz is 200, /readyz is 503 with listener unavailable.
        let (status, body) = get_probe(health_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "hyperspace-node");

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["listener"], "unavailable");
        assert_eq!(body["components"]["accept_loop"], "unavailable");
        assert_eq!(body["components"]["dag_state"], "ready");
        assert_eq!(body["components"]["replay_guard"], "ready");

        // 2. Bind listener and run accept loop -> /readyz becomes 200 with all components ready.
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let (_p2p_addr, accept_handle) = engine
            .bind_and_serve_with_health("127.0.0.1:0".parse().unwrap(), &monitor, shutdown_rx)
            .await
            .expect("bind and serve");

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        assert_eq!(body["components"]["listener"], "ready");
        assert_eq!(body["components"]["accept_loop"], "ready");
        assert_eq!(body["components"]["dag_state"], "ready");
        assert_eq!(body["components"]["replay_guard"], "ready");

        // 3. Stopping the accept loop marks /readyz 503 immediately while /healthz stays 200.
        let _ = shutdown_tx.send(());
        let _ = accept_handle.await;

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["listener"], "unavailable");
        assert_eq!(body["components"]["accept_loop"], "unavailable");

        let (status, body) = get_probe(health_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);

        health_handle.abort();
    }

    #[tokio::test]
    async fn readyz_returns_503_when_accept_loop_heartbeat_stalls() {
        let engine = MysticetiConsensusEngine::new("node-stall-test".into());
        let monitor =
            HyperspaceHealthMonitor::with_heartbeat_max_age(&engine, Duration::from_millis(60));
        let (health_addr, health_handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
                .await
                .unwrap();

        // Simulate bound listener + initial beat without further beats (stalled accept loop).
        monitor.set_listener_ready(true);
        monitor.beat();

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        assert_eq!(body["service"], "hyperspace-node");

        tokio::time::sleep(Duration::from_millis(90)).await;

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["accept_loop"], "unavailable");

        let (status, body) = get_probe(health_addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);

        health_handle.abort();
    }

    #[tokio::test]
    async fn loopback_server_rejects_non_loopback_address() {
        let engine = MysticetiConsensusEngine::new("node-loopback-test".into());
        let monitor = HyperspaceHealthMonitor::new(&engine);
        let err = spawn_loopback_health_server("0.0.0.0:0".parse().unwrap(), monitor.registry())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn readyz_state_store_check_is_non_blocking_under_write_contention_and_tracks_failure() {
        use crate::consensus::{
            AnchoredRootEntry, ConsensusStateError, ConsensusStateSnapshot, ConsensusStateStore,
            FramePersistenceBatch, SelfImprovementProposal, SqliteConsensusStateStore,
        };
        use crate::p2p::{sign_frame, HyperspaceMessage, HyperspaceResponse};
        use arkhe_afir::AfirSigner;
        use arkhe_core::Digest32;
        use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey};
        use arkhe_hyperspace_sdk::DagBlock;
        use arkhe_p2p_guard::AfirReplayPolicy;
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;
        use std::collections::BTreeMap;
        use std::sync::mpsc;

        struct BlockingStateStore {
            inner: SqliteConsensusStateStore,
            entered_tx: std::sync::Mutex<Option<mpsc::Sender<()>>>,
            release_rx: std::sync::Mutex<Option<mpsc::Receiver<bool>>>,
        }

        impl ConsensusStateStore for BlockingStateStore {
            fn load_snapshot(&self) -> Result<ConsensusStateSnapshot, ConsensusStateError> {
                self.inner.load_snapshot()
            }
            fn save_committee(
                &self,
                committee: &BTreeMap<String, MlDsa65PublicKey>,
            ) -> Result<(), ConsensusStateError> {
                self.inner.save_committee(committee)
            }
            fn append_dag_block(&self, block: &DagBlock) -> Result<(), ConsensusStateError> {
                self.inner.append_dag_block(block)
            }
            fn record_replay_entry(
                &self,
                sender: [u8; 32],
                message_id: [u8; 32],
                timestamp_secs: u64,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .record_replay_entry(sender, message_id, timestamp_secs)
            }
            fn prune_replay_entries(&self, cutoff_secs: u64) -> Result<usize, ConsensusStateError> {
                self.inner.prune_replay_entries(cutoff_secs)
            }
            fn put_anchored_afir_root(
                &self,
                inference_root: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .put_anchored_afir_root(inference_root, block_hash)
            }
            fn put_anchored_mmr_root(
                &self,
                bagged_peak_hash: Digest32,
                block_hash: Digest32,
            ) -> Result<(), ConsensusStateError> {
                self.inner
                    .put_anchored_mmr_root(bagged_peak_hash, block_hash)
            }
            fn put_admitted_proposal(
                &self,
                proposal: &SelfImprovementProposal,
            ) -> Result<(), ConsensusStateError> {
                self.inner.put_admitted_proposal(proposal)
            }
            fn delete_uncommitted_anchor(
                &self,
                block_hash: &Digest32,
                root: &AnchoredRootEntry,
            ) -> Result<(), ConsensusStateError> {
                self.inner.delete_uncommitted_anchor(block_hash, root)
            }
            fn persist_frame_atomic(
                &self,
                _batch: FramePersistenceBatch,
            ) -> Result<(), ConsensusStateError> {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let should_succeed = self
                    .release_rx
                    .lock()
                    .unwrap()
                    .take()
                    .and_then(|rx| rx.recv().ok())
                    .unwrap_or(true);
                if should_succeed {
                    Ok(())
                } else {
                    Err(ConsensusStateError::Persistence(
                        "falha de escrita simulada".into(),
                    ))
                }
            }
            fn health_check(&self) -> Result<(), ConsensusStateError> {
                self.inner.health_check()
            }
        }

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let store = Arc::new(BlockingStateStore {
            inner: SqliteConsensusStateStore::in_memory().unwrap(),
            entered_tx: std::sync::Mutex::new(Some(entered_tx)),
            release_rx: std::sync::Mutex::new(Some(release_rx)),
        });

        let engine = MysticetiConsensusEngine::with_state_store(
            "node-health-nonblocking".into(),
            SigningKey::generate(&mut OsRng),
            AfirReplayPolicy::default(),
            None,
            store,
        )
        .unwrap();

        let client_sk = SigningKey::generate(&mut OsRng);
        engine.allow_client(client_sk.verifying_key().to_bytes());
        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);
        engine.add_trusted_afir_key(afir_pk).unwrap();

        let monitor = HyperspaceHealthMonitor::new(&engine);
        let (health_addr, health_handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), monitor.registry())
                .await
                .unwrap();
        monitor.set_listener_ready(true);
        monitor.beat();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let receipt = afir_signer
            .issue_receipt(
                "sess-health",
                1,
                now,
                [0x55; 16],
                "bafk2-health",
                arkhe_core::hash_blake3(b"in-health"),
                arkhe_core::hash_blake3(b"out-health"),
                arkhe_core::hash_blake3(b"root-health"),
            )
            .unwrap();
        let frame = sign_frame(
            "client-health",
            &client_sk,
            serde_json::to_vec(&HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(receipt),
            })
            .unwrap(),
            now,
        );

        let write_engine = engine.clone();
        let write_task =
            tokio::spawn(
                async move { write_engine.process_authenticated_frame(&frame, now).await },
            );

        // Aguarda a tarefa blocking entrar em persist_frame_atomic.
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .unwrap()
            .expect("persist_frame_atomic deveria iniciar");

        // Mesmo com escrita SQLite bloqueada em andamento, /readyz responde imediatamente.
        let (status, body) = tokio::time::timeout(
            Duration::from_millis(250),
            get_probe(health_addr, "/readyz"),
        )
        .await
        .expect("/readyz não pode bloquear aguardando mutex de escrita SQLite");
        assert_eq!(status, 200);
        assert_eq!(body["components"]["state_store"], "ready");

        // Libera a escrita com falha e verifica transição fail-closed de /readyz para 503.
        release_tx.send(false).unwrap();
        let resp = write_task.await.unwrap();
        assert!(matches!(resp, HyperspaceResponse::Rejected { .. }));

        let (status, body) = get_probe(health_addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["components"]["state_store"], "unavailable");

        health_handle.abort();
    }
}
