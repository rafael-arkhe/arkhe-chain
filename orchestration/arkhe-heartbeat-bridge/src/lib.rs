//! Ponte de supervisão de heartbeat on-chain/off-chain (`arkhe-heartbeat-bridge`).
//!
//! Executa em processo OS isolado com credenciais `SO_PEERCRED` restritas:
//! 1. Lê ticks `ClockEndBlock` de `xclock-heartbeat-supervisor` (CosmWasm).
//! 2. Invoca `recordHeartbeat(uint64,uint64,bytes32)` em `SafetyPlane.sol` (AGI-EVM).
//! 3. Envia atualizações assinadas em Ed25519 ([`SignedHeartbeatUpdate`]) de TTL ao
//!    `arkhe-safety-daemon` sobre Unix domain socket (`SO_PEERCRED`).

use arkhe_safety_protocol::{
    decode_json_line, encode_json_line, CanonicalSafetyCommand, CanonicalSafetyResponse,
    SignedHeartbeatUpdate,
};
use async_trait::async_trait;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use thiserror::Error;

/// Separador de domínio BLAKE3 para derivação determinística do `proofHash` enviado a `SafetyPlane.sol`.
pub const XCLOCK_PROOF_HASH_DOMAIN: &[u8] = b"ARKHE:XCLOCK:HEARTBEAT_PROOF:v1\0";

/// Erros fail-closed da ponte de heartbeat.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("falha ao consultar xclock-heartbeat-supervisor: {0}")]
    XClockQuery(String),
    #[error("estado de heartbeat x/clock inválido: {0}")]
    InvalidTick(String),
    #[error("falha ao invocar SafetyPlane.recordHeartbeat: {0}")]
    ContractCall(String),
    #[error("falha de transporte IPC com arkhe-safety-daemon: {0}")]
    DaemonIpc(String),
    #[error("arkhe-safety-daemon rejeitou atualização de heartbeat: {0}")]
    DaemonRejected(String),
    #[error("erro de protocolo: {0}")]
    Protocol(#[from] arkhe_safety_protocol::ProtocolError),
}

/// Espelho do `HeartbeatStateResponse` emitido por `xclock-heartbeat-supervisor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XClockHeartbeatState {
    pub tick_count: u64,
    pub last_block_height: u64,
    pub last_block_time: u64,
    pub last_hash: String,
    #[serde(default)]
    pub unjail_count: u64,
    #[serde(default)]
    pub last_unjail_height: u64,
    #[serde(default)]
    pub last_unjail_time: u64,
}

/// Resultado de uma invocação bem-sucedida de `SafetyPlane.recordHeartbeat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordHeartbeatReceipt {
    pub juno_height: u64,
    pub juno_timestamp: u64,
    pub proof_hash_hex: String,
    pub calldata_hex: String,
    pub tx_hash: String,
}

/// Resultado de um ciclo `relay_once`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayOutcome {
    /// Nenhum novo bloco `ClockEndBlock` desde o último relay.
    NoNewTick { last_relayed_height: u64 },
    /// Tick confirmado em `SafetyPlane.sol` e TTL renovado no `arkhe-safety-daemon`.
    Relayed {
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash_hex: String,
        contract_tx_hash: String,
        daemon_ttl_remaining_ms: Option<u64>,
    },
}

/// Calcula o `bytes32 proofHash` determinístico a partir de um tick `ClockEndBlock`.
pub fn compute_proof_hash(state: &XClockHeartbeatState) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(XCLOCK_PROOF_HASH_DOMAIN);
    hasher.update(&state.tick_count.to_le_bytes());
    hasher.update(&state.last_block_height.to_le_bytes());
    hasher.update(&state.last_block_time.to_le_bytes());
    hasher.update(state.last_hash.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Codifica o calldata ABI exato para `SafetyPlane.sol::recordHeartbeat(uint64,uint64,bytes32)`.
pub fn encode_record_heartbeat_calldata(
    juno_height: u64,
    juno_timestamp: u64,
    proof_hash: [u8; 32],
) -> Vec<u8> {
    let selector = Keccak256::digest(b"recordHeartbeat(uint64,uint64,bytes32)");
    let mut out = Vec::with_capacity(4 + 32 * 3);
    out.extend_from_slice(&selector[..4]);

    let mut height_word = [0u8; 32];
    height_word[24..].copy_from_slice(&juno_height.to_be_bytes());
    out.extend_from_slice(&height_word);

    let mut ts_word = [0u8; 32];
    ts_word[24..].copy_from_slice(&juno_timestamp.to_be_bytes());
    out.extend_from_slice(&ts_word);

    out.extend_from_slice(&proof_hash);
    out
}

/// Fonte de leitura dos ticks `ClockEndBlock` de `xclock-heartbeat-supervisor`.
#[async_trait]
pub trait XClockSource: Send + Sync {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, BridgeError>;
}

/// Cliente REST/LCD CosmWasm para consultar `QueryMsg::HeartbeatState {}`.
pub struct CosmWasmRpcXClockSource {
    client: reqwest::Client,
    lcd_url: String,
    contract_address: String,
}

impl CosmWasmRpcXClockSource {
    pub fn new(lcd_url: impl Into<String>, contract_address: impl Into<String>) -> Self {
        Self {
            client: reqwest::Client::new(),
            lcd_url: lcd_url.into().trim_end_matches('/').to_string(),
            contract_address: contract_address.into(),
        }
    }
}

#[derive(Deserialize)]
struct CosmWasmSmartQueryEnvelope {
    data: XClockHeartbeatState,
}

#[async_trait]
impl XClockSource for CosmWasmRpcXClockSource {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, BridgeError> {
        let query_b64 =
            base64::engine::general_purpose::STANDARD.encode(br#"{"heartbeat_state":{}}"#);
        let url = format!(
            "{}/cosmwasm/wasm/v1/contract/{}/smart/{}",
            self.lcd_url, self.contract_address, query_b64
        );
        let resp = self
            .client
            .get(&url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| BridgeError::XClockQuery(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(BridgeError::XClockQuery(format!(
                "HTTP {} ao consultar {url}",
                resp.status()
            )));
        }
        let parsed: CosmWasmSmartQueryEnvelope = resp
            .json()
            .await
            .map_err(|e| BridgeError::XClockQuery(e.to_string()))?;
        Ok(parsed.data)
    }
}

/// Fonte em memória que replica a transição `sudo_clock_end_block` de `xclock-heartbeat-supervisor`.
#[derive(Debug, Default)]
pub struct InMemoryXClockSource {
    state: Mutex<XClockHeartbeatState>,
}

impl InMemoryXClockSource {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simula `SudoMsg::ClockEndBlock { hash }` em `(height, timestamp_secs)`.
    pub fn push_clock_end_block(
        &self,
        height: u64,
        timestamp_secs: u64,
        hash: impl Into<String>,
    ) -> Result<(), BridgeError> {
        let hash = hash.into();
        if hash.is_empty() || hash.len() > 128 {
            return Err(BridgeError::InvalidTick("invalid block hash".into()));
        }
        let mut st = self.state.lock().unwrap();
        if st.tick_count > 0 && height < st.last_block_height {
            return Err(BridgeError::InvalidTick(format!(
                "non-monotonic block height {height} < {}",
                st.last_block_height
            )));
        }
        st.tick_count = st.tick_count.saturating_add(1);
        st.last_block_height = height;
        st.last_block_time = timestamp_secs;
        st.last_hash = hash;
        Ok(())
    }
}

#[async_trait]
impl XClockSource for InMemoryXClockSource {
    async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, BridgeError> {
        Ok(self.state.lock().unwrap().clone())
    }
}

/// Destino on-chain para invocação de `SafetyPlane.sol::recordHeartbeat`.
#[async_trait]
pub trait SafetyPlaneContractSink: Send + Sync {
    async fn record_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<RecordHeartbeatReceipt, BridgeError>;
}

/// Cliente JSON-RPC EVM enviando `recordHeartbeat(uint64,uint64,bytes32)` para `SafetyPlane.sol`.
pub struct EvmRpcSafetyPlaneSink {
    client: reqwest::Client,
    rpc_url: String,
    contract_address: String,
    relayer_address: String,
}

impl EvmRpcSafetyPlaneSink {
    pub fn new(
        rpc_url: impl Into<String>,
        contract_address: impl Into<String>,
        relayer_address: impl Into<String>,
    ) -> Self {
        Self {
            client: reqwest::Client::new(),
            rpc_url: rpc_url.into(),
            contract_address: contract_address.into(),
            relayer_address: relayer_address.into(),
        }
    }
}

#[async_trait]
impl SafetyPlaneContractSink for EvmRpcSafetyPlaneSink {
    async fn record_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<RecordHeartbeatReceipt, BridgeError> {
        let calldata = encode_record_heartbeat_calldata(juno_height, juno_timestamp, proof_hash);
        let calldata_hex = format!("0x{}", hex::encode(&calldata));
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_sendTransaction",
            "params": [{
                "from": self.relayer_address,
                "to": self.contract_address,
                "data": calldata_hex,
            }]
        });
        let resp = self
            .client
            .post(&self.rpc_url)
            .timeout(Duration::from_secs(5))
            .json(&body)
            .send()
            .await
            .map_err(|e| BridgeError::ContractCall(e.to_string()))?;
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| BridgeError::ContractCall(e.to_string()))?;
        if let Some(err) = val.get("error") {
            return Err(BridgeError::ContractCall(err.to_string()));
        }
        let tx_hash = val
            .get("result")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BridgeError::ContractCall("missing tx hash in RPC response".into()))?
            .to_string();
        Ok(RecordHeartbeatReceipt {
            juno_height,
            juno_timestamp,
            proof_hash_hex: hex::encode(proof_hash),
            calldata_hex,
            tx_hash,
        })
    }
}

/// Estado determinístico fiel a `SafetyPlane.sol:L279-L332` para verificação integrada.
#[derive(Debug)]
pub struct SimulatedSafetyPlaneContract {
    inner: Mutex<SimulatedSafetyPlaneState>,
}

#[derive(Debug, Clone)]
struct SimulatedSafetyPlaneState {
    heartbeat_relayer: String,
    caller: String,
    heartbeat_enforced: bool,
    heartbeat_ttl_seconds: u64,
    block_timestamp: u64,
    last_heartbeat_block_height: u64,
    last_heartbeat_timestamp: u64,
    last_heartbeat_proof_hash: [u8; 32],
    recorded_calls: Vec<RecordHeartbeatReceipt>,
}

impl SimulatedSafetyPlaneContract {
    pub fn new(relayer: impl Into<String>, ttl_seconds: u64, initial_block_timestamp: u64) -> Self {
        let relayer = relayer.into();
        Self {
            inner: Mutex::new(SimulatedSafetyPlaneState {
                heartbeat_relayer: relayer.clone(),
                caller: relayer,
                heartbeat_enforced: true,
                heartbeat_ttl_seconds: ttl_seconds,
                block_timestamp: initial_block_timestamp,
                last_heartbeat_block_height: 0,
                last_heartbeat_timestamp: 0,
                last_heartbeat_proof_hash: [0u8; 32],
                recorded_calls: Vec::new(),
            }),
        }
    }

    pub fn set_block_timestamp(&self, ts: u64) {
        self.inner.lock().unwrap().block_timestamp = ts;
    }

    pub fn set_caller(&self, caller: impl Into<String>) {
        self.inner.lock().unwrap().caller = caller.into();
    }

    pub fn last_heartbeat_block_height(&self) -> u64 {
        self.inner.lock().unwrap().last_heartbeat_block_height
    }

    pub fn recorded_calls(&self) -> Vec<RecordHeartbeatReceipt> {
        self.inner.lock().unwrap().recorded_calls.clone()
    }

    /// Espelho exato de `SafetyPlane.sol::isHeartbeatFresh()`.
    pub fn is_heartbeat_fresh(&self) -> bool {
        let st = self.inner.lock().unwrap();
        if !st.heartbeat_enforced {
            return true;
        }
        if st.heartbeat_ttl_seconds == 0
            || st.last_heartbeat_timestamp == 0
            || st.last_heartbeat_block_height == 0
        {
            return false;
        }
        if st.block_timestamp < st.last_heartbeat_timestamp {
            return false;
        }
        (st.block_timestamp - st.last_heartbeat_timestamp) <= st.heartbeat_ttl_seconds
    }
}

#[async_trait]
impl SafetyPlaneContractSink for SimulatedSafetyPlaneContract {
    async fn record_heartbeat(
        &self,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<RecordHeartbeatReceipt, BridgeError> {
        let mut st = self.inner.lock().unwrap();
        if st.heartbeat_relayer.is_empty() || st.caller != st.heartbeat_relayer {
            return Err(BridgeError::ContractCall("Unauthorized()".into()));
        }
        if juno_height == 0 || juno_timestamp == 0 || proof_hash == [0u8; 32] {
            return Err(BridgeError::ContractCall("InvalidHeartbeat()".into()));
        }
        if juno_height <= st.last_heartbeat_block_height {
            return Err(BridgeError::ContractCall(format!(
                "StaleHeartbeatHeight({}, {})",
                juno_height, st.last_heartbeat_block_height
            )));
        }

        let effective_ts = juno_timestamp.min(st.block_timestamp);
        st.last_heartbeat_block_height = juno_height;
        st.last_heartbeat_timestamp = effective_ts;
        st.last_heartbeat_proof_hash = proof_hash;

        let calldata = encode_record_heartbeat_calldata(juno_height, juno_timestamp, proof_hash);
        let calldata_hex = format!("0x{}", hex::encode(&calldata));
        let tx_hash = format!("0x{}", hex::encode(blake3::hash(&calldata).as_bytes()));
        let receipt = RecordHeartbeatReceipt {
            juno_height,
            juno_timestamp,
            proof_hash_hex: hex::encode(proof_hash),
            calldata_hex,
            tx_hash,
        };
        st.recorded_calls.push(receipt.clone());
        Ok(receipt)
    }
}

/// Serviço `arkhe-heartbeat-bridge` que conecta `xclock-heartbeat-supervisor`, `SafetyPlane.sol`
/// e `arkhe-safety-daemon`.
pub struct HeartbeatBridge {
    relayer_id: String,
    signing_key: SigningKey,
    daemon_socket: PathBuf,
    daemon_timeout: Duration,
    ttl_ms: u64,
    xclock: Arc<dyn XClockSource>,
    contract: Arc<dyn SafetyPlaneContractSink>,
    last_relayed_height: AtomicU64,
    seq: AtomicU64,
}

impl HeartbeatBridge {
    pub fn new(
        relayer_id: impl Into<String>,
        signing_key: SigningKey,
        daemon_socket: impl Into<PathBuf>,
        ttl_ms: u64,
        xclock: Arc<dyn XClockSource>,
        contract: Arc<dyn SafetyPlaneContractSink>,
    ) -> Self {
        Self {
            relayer_id: relayer_id.into(),
            signing_key,
            daemon_socket: daemon_socket.into(),
            daemon_timeout: Duration::from_millis(500),
            ttl_ms,
            xclock,
            contract,
            last_relayed_height: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    pub fn daemon_socket(&self) -> &Path {
        &self.daemon_socket
    }

    /// Executa um ciclo completo de relay:
    /// `xclock-heartbeat-supervisor` -> `SafetyPlane.sol::recordHeartbeat` -> `arkhe-safety-daemon`.
    pub async fn relay_once(&self) -> Result<RelayOutcome, BridgeError> {
        let state = self.xclock.fetch_heartbeat_state().await?;
        let last_height = self.last_relayed_height.load(Ordering::Acquire);
        if state.last_block_height == 0 || state.last_block_height <= last_height {
            return Ok(RelayOutcome::NoNewTick {
                last_relayed_height: last_height,
            });
        }
        if state.last_block_time == 0 || state.last_hash.trim().is_empty() {
            return Err(BridgeError::InvalidTick(
                "tick x/clock sem timestamp ou hash de bloco".into(),
            ));
        }

        let proof_hash = compute_proof_hash(&state);
        let contract_receipt = self
            .contract
            .record_heartbeat(state.last_block_height, state.last_block_time, proof_hash)
            .await?;

        let update = SignedHeartbeatUpdate::sign(
            &self.signing_key,
            state.last_block_height,
            state.last_block_time,
            &contract_receipt.proof_hash_hex,
            self.ttl_ms,
            &self.relayer_id,
        )?;

        let next_seq = self.seq.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        let resp = send_daemon_command(
            &self.daemon_socket,
            self.daemon_timeout,
            &CanonicalSafetyCommand::Heartbeat {
                seq: next_seq,
                onchain_update: Some(update),
            },
        )
        .await?;

        if !resp.ok || !resp.onchain_heartbeat_fresh {
            return Err(BridgeError::DaemonRejected(format!(
                "code={} error={:?}",
                resp.code, resp.error
            )));
        }

        self.last_relayed_height
            .store(state.last_block_height, Ordering::Release);

        Ok(RelayOutcome::Relayed {
            juno_height: state.last_block_height,
            juno_timestamp: state.last_block_time,
            proof_hash_hex: contract_receipt.proof_hash_hex,
            contract_tx_hash: contract_receipt.tx_hash,
            daemon_ttl_remaining_ms: resp.onchain_heartbeat_ttl_remaining_ms,
        })
    }
}

/// Envia um comando canônico ao `arkhe-safety-daemon` sobre socket Unix autenticado (`SO_PEERCRED`).
pub async fn send_daemon_command(
    socket_path: &Path,
    timeout: Duration,
    cmd: &CanonicalSafetyCommand,
) -> Result<CanonicalSafetyResponse, BridgeError> {
    #[cfg(not(unix))]
    {
        let _ = (socket_path, timeout, cmd);
        Err(BridgeError::DaemonIpc(
            "unsupported non-Unix platform".into(),
        ))
    }
    #[cfg(unix)]
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        let payload = encode_json_line(cmd)?;
        let fut = async {
            let mut stream = UnixStream::connect(socket_path)
                .await
                .map_err(|e| BridgeError::DaemonIpc(e.to_string()))?;
            stream
                .write_all(&payload)
                .await
                .map_err(|e| BridgeError::DaemonIpc(e.to_string()))?;
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let read = reader
                .read_line(&mut line)
                .await
                .map_err(|e| BridgeError::DaemonIpc(e.to_string()))?;
            if read == 0 {
                return Err(BridgeError::DaemonIpc("empty response from daemon".into()));
            }
            decode_json_line::<CanonicalSafetyResponse>(&line).map_err(BridgeError::from)
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| BridgeError::DaemonIpc("timeout waiting for safety daemon".into()))?
    }
}

/// Executa o loop de relay da ponte até `shutdown_rx` sinalizar `true`.
///
/// Atualiza `heartbeat_file` em ciclos saudáveis para que o `arkhe-health-agent` exponha
/// `/healthz` e `/readyz` sem embutir `axum` no binário.
pub async fn run_bridge_loop(
    bridge: &HeartbeatBridge,
    poll_interval: Duration,
    heartbeat_file: Option<&Path>,
    ready: Arc<std::sync::atomic::AtomicBool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    ready.store(false, Ordering::SeqCst);
    let mut interval = tokio::time::interval(poll_interval.max(Duration::from_millis(50)));
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = interval.tick() => {
                match bridge.relay_once().await {
                    Ok(RelayOutcome::Relayed {
                        juno_height,
                        contract_tx_hash,
                        daemon_ttl_remaining_ms,
                        ..
                    }) => {
                        ready.store(true, Ordering::SeqCst);
                        tracing::info!(
                            juno_height,
                            %contract_tx_hash,
                            ?daemon_ttl_remaining_ms,
                            "heartbeat on-chain confirmado e TTL atualizado no daemon"
                        );
                        metrics::counter!(
                            "arkhe_heartbeat_bridge_cycles_total",
                            "outcome" => "relayed"
                        )
                        .increment(1);
                        if let Some(hb) = heartbeat_file {
                            let _ = arkhe_observability::touch_heartbeat_file(hb);
                        }
                    }
                    Ok(RelayOutcome::NoNewTick { .. }) => {
                        ready.store(true, Ordering::SeqCst);
                        metrics::counter!(
                            "arkhe_heartbeat_bridge_cycles_total",
                            "outcome" => "no_new_tick"
                        )
                        .increment(1);
                        if let Some(hb) = heartbeat_file {
                            let _ = arkhe_observability::touch_heartbeat_file(hb);
                        }
                    }
                    Err(err) => {
                        ready.store(false, Ordering::SeqCst);
                        metrics::counter!(
                            "arkhe_heartbeat_bridge_cycles_total",
                            "outcome" => "error"
                        )
                        .increment(1);
                        tracing::error!(
                            error = %err,
                            "falha no ciclo de relay de heartbeat (daemon entrará em fail-closed ao vencer o TTL)"
                        );
                    }
                }
            }
        }
    }
    ready.store(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_heartbeat_calldata_matches_solidity_abi_signature() {
        let proof = [0xABu8; 32];
        let data = encode_record_heartbeat_calldata(42, 1_700_000_000, proof);
        assert_eq!(data.len(), 100);
        let expected_selector = &Keccak256::digest(b"recordHeartbeat(uint64,uint64,bytes32)")[..4];
        assert_eq!(&data[..4], expected_selector);
        assert_eq!(u64::from_be_bytes(data[28..36].try_into().unwrap()), 42);
        assert_eq!(
            u64::from_be_bytes(data[60..68].try_into().unwrap()),
            1_700_000_000
        );
        assert_eq!(&data[68..100], &proof);
    }

    #[tokio::test]
    async fn heartbeat_bridge_readyz_flips_503_on_relay_error() {
        use arkhe_safety_daemon::{
            active_stop::ActiveStopConfig,
            ipc::{serve_unix_socket, SafetyPlaneConfig, SafetyPlaneEngine},
            watchdog::{MockMonotonicClock, WatchdogThresholds},
        };
        use std::sync::atomic::AtomicBool;
        use std::time::{Instant, SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct ToggleableXClockSource {
            inner: InMemoryXClockSource,
            fail: AtomicBool,
        }

        #[async_trait]
        impl XClockSource for ToggleableXClockSource {
            async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, BridgeError> {
                if self.fail.load(Ordering::SeqCst) {
                    return Err(BridgeError::XClockQuery(
                        "xclock indisponível simulado".into(),
                    ));
                }
                self.inner.fetch_heartbeat_state().await
            }
        }

        async fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut raw = String::new();
            stream.read_to_string(&mut raw).await.unwrap();
            let status = raw
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let body = raw
                .split_once("\r\n\r\n")
                .map(|(_, b)| b.to_string())
                .unwrap_or_default();
            (status, body)
        }

        async fn wait_for_readyz_status(
            addr: std::net::SocketAddr,
            expected: u16,
        ) -> serde_json::Value {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let (status, body) = http_get(addr, "/readyz").await;
                if status == expected {
                    return serde_json::from_str(&body).unwrap();
                }
                assert!(
                    Instant::now() < deadline,
                    "timeout aguardando /readyz retornar HTTP {expected}, último status={status}, body={body}"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("arkhe-hb-readyz-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("safety-daemon.sock");

        let uid = unsafe { libc::geteuid() };
        let bridge_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let receipt_key = SigningKey::from_bytes(&[0x56u8; 32]);
        let clock = Arc::new(MockMonotonicClock::new(1_000_000_000));
        let (daemon_journal, _daemon_writer) =
            arkhe_safety_daemon::audit::AuditJournalHandle::spawn(
                dir.join("readyz-audit.ndjson"),
                receipt_key.clone(),
                arkhe_safety_daemon::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
            )
            .unwrap();
        let engine = Arc::new(
            SafetyPlaneEngine::new(
                SafetyPlaneConfig {
                    arkhe_uids: vec![uid],
                    operator_uids: vec![uid.saturating_add(1)],
                    limits: std::collections::HashMap::new(),
                    initial_joints: vec![],
                    verifying_key: None,
                    watchdog_thresholds: WatchdogThresholds::default(),
                    active_stop_config: ActiveStopConfig::default(),
                    pinned_cpu: None,
                    capabilities: vec![],
                },
                clock,
                receipt_key,
                daemon_journal,
            )
            .unwrap()
            .with_heartbeat_bridge(vec![uid], bridge_key.verifying_key(), Some(5_000)),
        );
        let server = serve_unix_socket(&sock, engine).await.unwrap();

        let xclock = Arc::new(ToggleableXClockSource {
            inner: InMemoryXClockSource::new(),
            fail: AtomicBool::new(false),
        });
        xclock
            .inner
            .push_clock_end_block(301, 1_700_000_300, "block-hash-301")
            .unwrap();
        let contract = Arc::new(SimulatedSafetyPlaneContract::new(
            "0x3333333333333333333333333333333333333333",
            10,
            1_700_000_300,
        ));
        let bridge = Arc::new(HeartbeatBridge::new(
            "arkhe-heartbeat-bridge-readyz",
            bridge_key,
            &sock,
            5_000,
            xclock.clone(),
            contract,
        ));

        let ready = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready);
        let registry = Arc::new(
            arkhe_health::HealthRegistry::new("arkhe-heartbeat-bridge").with_check(
                arkhe_health::SyncHealthCheck::new("heartbeat_relay", move || {
                    ready_flag.load(Ordering::SeqCst)
                }),
            ),
        );
        let (admin_shutdown_tx, admin_shutdown_rx) = tokio::sync::watch::channel(false);
        let (addr, admin_handle) = arkhe_health::axum::spawn_loopback_admin_server(
            "127.0.0.1:0".parse().unwrap(),
            registry,
            admin_shutdown_rx,
        )
        .await
        .unwrap();

        // 1. Antes do primeiro ciclo de relay, /readyz deve responder HTTP 503.
        let (initial_status, initial_body) = http_get(addr, "/readyz").await;
        assert_eq!(initial_status, 503);
        let initial_json: serde_json::Value = serde_json::from_str(&initial_body).unwrap();
        assert_eq!(initial_json["ready"], false);
        assert_eq!(initial_json["components"]["heartbeat_relay"], "unavailable");

        // 2. Após relay bem-sucedido (Relayed / NoNewTick), /readyz deve responder HTTP 200.
        let (loop_shutdown_tx, loop_shutdown_rx) = tokio::sync::watch::channel(false);
        let bridge_clone = Arc::clone(&bridge);
        let ready_for_loop = Arc::clone(&ready);
        let loop_handle = tokio::spawn(async move {
            run_bridge_loop(
                &bridge_clone,
                Duration::from_millis(50),
                None,
                ready_for_loop,
                loop_shutdown_rx,
            )
            .await;
        });

        let healthy_json = wait_for_readyz_status(addr, 200).await;
        assert_eq!(healthy_json["ready"], true);
        assert_eq!(healthy_json["components"]["heartbeat_relay"], "ready");

        // 3. Em caso de erro no relay (Err), /readyz deve virar imediatamente para HTTP 503.
        xclock.fail.store(true, Ordering::SeqCst);
        let error_json = wait_for_readyz_status(addr, 503).await;
        assert_eq!(error_json["ready"], false);
        assert_eq!(error_json["components"]["heartbeat_relay"], "unavailable");

        // 4. Quando o relay volta a responder (NoNewTick), /readyz retorna HTTP 200.
        xclock.fail.store(false, Ordering::SeqCst);
        let recovered_json = wait_for_readyz_status(addr, 200).await;
        assert_eq!(recovered_json["ready"], true);

        // 5. No shutdown, /readyz deve retornar HTTP 503.
        let _ = loop_shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), loop_handle)
            .await
            .expect("run_bridge_loop deve encerrar no shutdown")
            .unwrap();
        let (shutdown_status, _) = http_get(addr, "/readyz").await;
        assert_eq!(shutdown_status, 503);

        let _ = admin_shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), admin_handle)
            .await
            .expect("admin server deve encerrar graciosamente")
            .unwrap();
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
