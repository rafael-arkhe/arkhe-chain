//! Módulo relayer embutido no `arkhe-safety-gateway`.
//!
//! Delega a consulta a `xclock-heartbeat-supervisor`, o envio de
//! `recordHeartbeat(uint64,uint64,bytes32)` para `SafetyPlane.sol` e a
//! codificação ABI ao crate canônico `arkhe-lease-distributor`, usando a
//! derivação SHA-256 canônica [`derive_evm_proof_hash`] de
//! `arkhe-safety-lease-core` (via `arkhe_kernel::safety_lease`). Qualquer
//! expiração de TTL, veto on-chain ou falha de comunicação dispara
//! `trigger_e_stop` fail-closed em `arkhe-safety-daemon`.

use crate::daemon_client::SafetyDaemonClient;
pub use arkhe_kernel::safety_lease::derive_evm_proof_hash;
pub use arkhe_lease_distributor::{
    encode_record_heartbeat_calldata, solidity_selector, CosmWasmXClockObserver, DistributorError,
    EvmJsonRpcSafetyPlaneClient, EvmSafetyPlaneState, SafetyPlaneEvmClient, XClockHeartbeatState,
    XClockObserver,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Resultado de um ciclo do relayer de heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayerTickOutcome {
    Synced { juno_height: u64, ttl_secs: u64 },
    HeartbeatAlreadyCurrent { juno_height: u64 },
    EStopTriggered { reason: String },
}

/// Configuração do relayer embutido no `arkhe-safety-gateway`.
#[derive(Debug, Clone)]
pub struct RelayerConfig {
    pub heartbeat_ttl_secs: u64,
    pub poll_interval: Duration,
}

impl Default for RelayerConfig {
    fn default() -> Self {
        Self {
            heartbeat_ttl_secs: 30,
            poll_interval: Duration::from_secs(5),
        }
    }
}

/// Relayer embutido que conecta `xclock-heartbeat-supervisor`, `SafetyPlane.sol`
/// (via traits canônicas de `arkhe-lease-distributor`) e `arkhe-safety-daemon`.
pub struct HeartbeatRelayer {
    supervisor: Arc<dyn XClockObserver>,
    onchain: Arc<dyn SafetyPlaneEvmClient>,
    daemon: SafetyDaemonClient,
    config: RelayerConfig,
    last_relayed_height: AtomicU64,
}

impl HeartbeatRelayer {
    pub fn new(
        supervisor: Arc<dyn XClockObserver>,
        onchain: Arc<dyn SafetyPlaneEvmClient>,
        daemon: SafetyDaemonClient,
        config: RelayerConfig,
    ) -> Self {
        Self {
            supervisor,
            onchain,
            daemon,
            config,
            last_relayed_height: AtomicU64::new(0),
        }
    }

    /// Executa um ciclo síncrono de leitura, publicação on-chain e sincronização de TTL.
    ///
    /// Fail-closed: qualquer veto on-chain (`circuitBreakerTripped` ou `SAFETY_VETO`),
    /// expiração de TTL (`!isHeartbeatFresh` ou relógio além do TTL) ou falha de
    /// comunicação aciona `trigger_e_stop` em `arkhe-safety-daemon`.
    pub async fn sync_once(&self) -> RelayerTickOutcome {
        self.sync_once_at(current_unix_secs()).await
    }

    pub async fn sync_once_at(&self, now_unix_secs: u64) -> RelayerTickOutcome {
        // 1. Verificar estado atual on-chain (vetos / disjuntor têm precedência imediata).
        let onchain_before = match self.onchain.fetch_safety_state().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_safety_plane_unreachable:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        if onchain_before.circuit_breaker_tripped || onchain_before.safety_veto_active {
            let reason = if onchain_before.safety_veto_active {
                "onchain_safety_veto_active".to_string()
            } else {
                "onchain_circuit_breaker_tripped".to_string()
            };
            let _ = self.daemon.trigger_e_stop(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 2. Consultar estado de heartbeat no supervisor CosmWasm x/clock v2.
        let hb = match self.supervisor.fetch_heartbeat_state().await {
            Ok(state) => state,
            Err(err) => {
                let reason = format!("xclock_supervisor_unreachable:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        let ttl_secs = if onchain_before.heartbeat_ttl_seconds > 0 {
            onchain_before
                .heartbeat_ttl_seconds
                .min(self.config.heartbeat_ttl_secs.max(1))
        } else {
            self.config.heartbeat_ttl_secs
        };

        if hb.last_block_height == 0 || hb.last_block_time == 0 || ttl_secs == 0 {
            let reason = "xclock_heartbeat_uninitialized_or_zero_ttl".to_string();
            let _ = self.daemon.trigger_e_stop(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        if hb.last_hash.trim().is_empty() {
            let reason = "xclock_invalid_proof_hash:last_hash_empty".to_string();
            let _ = self.daemon.trigger_e_stop(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 3. Verificar expiração de TTL do heartbeat vindo do supervisor Juno.
        let age_secs = now_unix_secs.saturating_sub(hb.last_block_time);
        if age_secs > ttl_secs {
            let reason = format!(
                "xclock_heartbeat_ttl_expired:age={}s>ttl={}s",
                age_secs, ttl_secs
            );
            let _ = self.daemon.trigger_e_stop(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // Derivação SHA-256 canônica compartilhada com `arkhe-lease-distributor`.
        let proof_hash =
            derive_evm_proof_hash(hb.last_block_height, hb.last_block_time, &hb.last_hash);

        let prev_height = self.last_relayed_height.load(Ordering::Acquire);
        if hb.last_block_height > prev_height {
            // 4. Publicar recordHeartbeat em SafetyPlane.sol via cliente canônico.
            if let Err(err) = self
                .onchain
                .record_heartbeat(hb.last_block_height, hb.last_block_time, proof_hash)
                .await
            {
                let reason = format!("safety_plane_record_heartbeat_failed:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
            self.last_relayed_height
                .store(hb.last_block_height, Ordering::Release);
        }

        // 5. Revalidar on-chain que isHeartbeatFresh permanece verdadeiro e sem disjuntor/veto.
        let onchain_after = match self.onchain.fetch_safety_state().await {
            Ok(status) => status,
            Err(err) => {
                let reason = format!("onchain_post_heartbeat_check_failed:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                return RelayerTickOutcome::EStopTriggered { reason };
            }
        };

        if onchain_after.circuit_breaker_tripped
            || onchain_after.safety_veto_active
            || !onchain_after.is_heartbeat_fresh
        {
            let reason = format!(
                "onchain_safety_plane_not_fresh:circuit_breaker={},safety_veto={},heartbeat_fresh={}",
                onchain_after.circuit_breaker_tripped,
                onchain_after.safety_veto_active,
                onchain_after.is_heartbeat_fresh
            );
            let _ = self.daemon.trigger_e_stop(&reason).await;
            return RelayerTickOutcome::EStopTriggered { reason };
        }

        // 6. Sincronizar TTL restante com arkhe-safety-daemon.
        let remaining_ttl = ttl_secs.saturating_sub(age_secs).max(1);
        let proof_hash_hex = hex::encode(proof_hash);
        match self
            .daemon
            .sync_external_heartbeat(
                hb.last_block_height,
                hb.last_block_time,
                remaining_ttl,
                &proof_hash_hex,
            )
            .await
        {
            Ok(resp) if resp.ok => {
                if hb.last_block_height > prev_height {
                    RelayerTickOutcome::Synced {
                        juno_height: hb.last_block_height,
                        ttl_secs: remaining_ttl,
                    }
                } else {
                    RelayerTickOutcome::HeartbeatAlreadyCurrent {
                        juno_height: hb.last_block_height,
                    }
                }
            }
            Ok(resp) => {
                let reason = format!("daemon_heartbeat_sync_rejected:{}", resp.code);
                let _ = self.daemon.trigger_e_stop(&reason).await;
                RelayerTickOutcome::EStopTriggered { reason }
            }
            Err(err) => {
                let reason = format!("daemon_heartbeat_sync_failed:{err}");
                let _ = self.daemon.trigger_e_stop(&reason).await;
                RelayerTickOutcome::EStopTriggered { reason }
            }
        }
    }

    /// Inicia o loop assíncrono periódico do relayer até o cancelamento da task.
    pub fn spawn_loop(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let interval = self.config.poll_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let _ = self.sync_once().await;
            }
        })
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
