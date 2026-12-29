//! Ponte de supervisão de heartbeat on-chain/off-chain (`arkhe-heartbeat-bridge`).
//!
//! Executa em processo OS isolado com credenciais `SO_PEERCRED` restritas:
//! 1. Lê ticks `ClockEndBlock` de `xclock-heartbeat-supervisor` (CosmWasm).
//! 2. Invoca `recordHeartbeat(uint64,uint64,bytes32)` em `SafetyPlane.sol` (AGI-EVM).
//! 3. Envia atualizações assinadas em Ed25519 ([`SignedHeartbeatUpdate`]) de TTL ao
//!    `arkhe-safety-daemon` sobre Unix domain socket (`SO_PEERCRED`).

pub mod leash_beacon;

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
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use thiserror::Error;

/// Separador de domínio BLAKE3 para derivação determinística do `proofHash` enviado a `SafetyPlane.sol`.
pub const XCLOCK_PROOF_HASH_DOMAIN: &[u8] = b"ARKHE:XCLOCK:HEARTBEAT_PROOF:v1\0";
/// Timeout padrão de conexão TCP/TLS para os clientes HTTP/JSON-RPC da ponte de heartbeat.
pub const DEFAULT_BRIDGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout padrão total de requisição HTTP/JSON-RPC da ponte de heartbeat.
pub const DEFAULT_BRIDGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Tamanho máximo aceito para respostas HTTP/JSON-RPC da ponte de heartbeat (1 MiB).
pub const MAX_BRIDGE_RESPONSE_BYTES: usize = 1024 * 1024;
/// Tamanho máximo aceito para uma linha de resposta IPC Unix do `arkhe-safety-daemon` (64 KiB).
pub const MAX_HEARTBEAT_IPC_LINE_BYTES: usize = 64 * 1024;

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
    #[error("URL de endpoint HTTP inválida: {0}")]
    InvalidEndpointUrl(String),
    #[error("redirecionamento HTTP rejeitado (status {0})")]
    RedirectRejected(u16),
    #[error("resposta HTTP excede o limite de {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("latch persistente do Warden W2 ativo: relay de heartbeat bloqueado fail-closed")]
    WardenW2Latched,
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

fn validate_bridge_url(raw: &str) -> Result<String, BridgeError> {
    arkhe_core::egress::validate_rpc_or_http_endpoint(raw, true)
        .map(|_| raw.trim().to_string())
        .map_err(|e| BridgeError::InvalidEndpointUrl(e.to_string()))
}

fn build_bridge_http_client() -> Result<reqwest::Client, BridgeError> {
    arkhe_core::egress::build_hardened_http_client(
        DEFAULT_BRIDGE_TIMEOUT,
        DEFAULT_BRIDGE_CONNECT_TIMEOUT,
        true,
    )
    .map_err(|e| BridgeError::XClockQuery(format!("falha ao construir cliente HTTP: {e}")))
}

/// Injeta cabeçalhos W3C (`traceparent` e `tracestate`) do span ativo na requisição HTTP
/// sem sobrescrever cabeçalhos já definidos explicitamente pelo chamador.
fn with_w3c_trace_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    arkhe_telemetry::apply_w3c_trace_headers(
        req,
        |builder, name| {
            builder
                .try_clone()
                .and_then(|cloned| cloned.build().ok())
                .is_some_and(|built| built.headers().contains_key(name))
        },
        |builder, name, value| builder.header(name, value),
    )
}

async fn read_bridge_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    map_transport: fn(String) -> BridgeError,
) -> Result<Vec<u8>, BridgeError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(BridgeError::ResponseTooLarge { max_bytes });
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| map_transport(e.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BridgeError::ResponseTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl CosmWasmRpcXClockSource {
    pub fn new(
        lcd_url: impl Into<String>,
        contract_address: impl Into<String>,
    ) -> Result<Self, BridgeError> {
        let lcd_url = validate_bridge_url(&lcd_url.into())?
            .trim_end_matches('/')
            .to_string();
        let client = build_bridge_http_client()?;
        Ok(Self {
            client,
            lcd_url,
            contract_address: contract_address.into(),
        })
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
        let resp = with_w3c_trace_headers(self.client.get(&url).timeout(DEFAULT_BRIDGE_TIMEOUT))
            .send()
            .await
            .map_err(|e| BridgeError::XClockQuery(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(BridgeError::RedirectRejected(status.as_u16()));
        }
        if !status.is_success() {
            return Err(BridgeError::XClockQuery(format!(
                "HTTP {status} ao consultar {url}"
            )));
        }
        let body =
            read_bridge_body_bounded(resp, MAX_BRIDGE_RESPONSE_BYTES, BridgeError::XClockQuery)
                .await?;
        let parsed: CosmWasmSmartQueryEnvelope =
            serde_json::from_slice(&body).map_err(|e| BridgeError::XClockQuery(e.to_string()))?;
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
    ) -> Result<Self, BridgeError> {
        let rpc_url = validate_bridge_url(&rpc_url.into())?;
        let client =
            build_bridge_http_client().map_err(|e| BridgeError::ContractCall(e.to_string()))?;
        Ok(Self {
            client,
            rpc_url,
            contract_address: contract_address.into(),
            relayer_address: relayer_address.into(),
        })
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
        let resp = with_w3c_trace_headers(
            self.client
                .post(&self.rpc_url)
                .timeout(DEFAULT_BRIDGE_TIMEOUT)
                .json(&body),
        )
        .send()
        .await
        .map_err(|e| BridgeError::ContractCall(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(BridgeError::RedirectRejected(status.as_u16()));
        }
        if !status.is_success() {
            return Err(BridgeError::ContractCall(format!(
                "HTTP {status} ao invocar endpoint RPC {}",
                self.rpc_url
            )));
        }
        let body_bytes =
            read_bridge_body_bounded(resp, MAX_BRIDGE_RESPONSE_BYTES, BridgeError::ContractCall)
                .await?;
        let val: serde_json::Value = serde_json::from_slice(&body_bytes)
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
    warden_w2: Option<Arc<dyn leash_beacon::WardenW2LatchSink>>,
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
            warden_w2: None,
            last_relayed_height: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }
    }

    /// Acopla um latch persistente `Warden W2` ao `HeartbeatBridge` para bloqueio fail-closed.
    #[must_use]
    pub fn with_warden_w2_latch(
        mut self,
        warden_w2: Arc<dyn leash_beacon::WardenW2LatchSink>,
    ) -> Self {
        self.warden_w2 = Some(warden_w2);
        self
    }

    pub fn daemon_socket(&self) -> &Path {
        &self.daemon_socket
    }

    /// Executa um ciclo completo de relay:
    /// `xclock-heartbeat-supervisor` -> `SafetyPlane.sol::recordHeartbeat` -> `arkhe-safety-daemon`.
    pub async fn relay_once(&self) -> Result<RelayOutcome, BridgeError> {
        if self
            .warden_w2
            .as_ref()
            .is_some_and(|latch| latch.is_latched())
        {
            return Err(BridgeError::WardenW2Latched);
        }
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
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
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
            let mut reader = BufReader::new(stream.take((MAX_HEARTBEAT_IPC_LINE_BYTES + 1) as u64));
            let mut line = String::new();
            let read = reader
                .read_line(&mut line)
                .await
                .map_err(|e| BridgeError::DaemonIpc(e.to_string()))?;
            if read == 0 {
                return Err(BridgeError::DaemonIpc("empty response from daemon".into()));
            }
            if read > MAX_HEARTBEAT_IPC_LINE_BYTES {
                return Err(BridgeError::DaemonIpc(format!(
                    "ipc response exceeds max line size of {MAX_HEARTBEAT_IPC_LINE_BYTES} bytes"
                )));
            }
            if !line.ends_with('\n') {
                return Err(BridgeError::DaemonIpc(
                    "ipc response missing trailing newline delimiter".into(),
                ));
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
    ready: Arc<AtomicBool>,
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
    async fn rpc_clients_reject_invalid_url_redirects_and_oversized_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Rejeita URLs inseguras (plain HTTP externo, userinfo, RFC1918/CGNAT/ULA, link-local/metadata).
        for bad_url in [
            "http://lcd.juno.example",
            "https://user:pass@lcd.juno.example",
            "https://10.0.0.1",
            "https://100.64.0.1",
            "https://[fc00::1]",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "http://[fe80::1]:1317",
            "http://[::ffff:169.254.169.254]:8545",
        ] {
            assert!(
                matches!(
                    CosmWasmRpcXClockSource::new(bad_url, "juno1contract"),
                    Err(BridgeError::InvalidEndpointUrl(_))
                ),
                "CosmWasmRpcXClockSource deve rejeitar URL insegura: {bad_url}"
            );
            assert!(
                matches!(
                    EvmRpcSafetyPlaneSink::new(bad_url, "0x1111", "0x2222"),
                    Err(BridgeError::InvalidEndpointUrl(_))
                ),
                "EvmRpcSafetyPlaneSink deve rejeitar URL insegura: {bad_url}"
            );
        }

        // 1b. build_bridge_http_client aplica SafeEgressResolver (falha fechado em metadata e IPs privados).
        let hardened_client = build_bridge_http_client().expect("cliente HTTP endurecido");
        let started = std::time::Instant::now();
        assert!(
            hardened_client
                .get("http://metadata.google.internal/")
                .send()
                .await
                .is_err(),
            "build_bridge_http_client deve bloquear metadata via SafeEgressResolver"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "SafeEgressResolver deve rejeitar metadata imediatamente sem I/O"
        );
        let resolver = arkhe_core::egress::SafeEgressResolver::new(true);
        assert!(resolver
            .validate_addrs(vec!["10.0.0.1:443".parse().unwrap()])
            .is_err());
        assert!(resolver
            .validate_addrs(vec!["100.64.0.1:443".parse().unwrap()])
            .is_err());
        assert!(resolver
            .validate_addrs(vec!["[fc00::1]:443".parse().unwrap()])
            .is_err());
        assert!(resolver
            .validate_addrs(vec!["[fd00:ec2::254]:80".parse().unwrap()])
            .is_err());

        // 2. Rejeita redirect HTTP 302 em ambos clientes sem seguir.
        let evil_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_addr = evil_listener.local_addr().unwrap();
        let evil_hit = Arc::new(AtomicBool::new(false));
        let evil_hit_flag = Arc::clone(&evil_hit);
        let evil_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = evil_listener.accept().await {
                evil_hit_flag.store(true, Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = redirect_listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let xclock =
            CosmWasmRpcXClockSource::new(format!("http://{redirect_addr}"), "juno1contract")
                .unwrap();
        let xclock_err = xclock
            .fetch_heartbeat_state()
            .await
            .expect_err("CosmWasmRpcXClockSource deve rejeitar 302");
        assert!(
            matches!(xclock_err, BridgeError::RedirectRejected(302)),
            "esperado RedirectRejected(302) em xclock, obtido: {xclock_err:?}"
        );

        let sink =
            EvmRpcSafetyPlaneSink::new(format!("http://{redirect_addr}"), "0x1111", "0x2222")
                .unwrap();
        let sink_err = sink
            .record_heartbeat(10, 1_700_000_000, [0xAAu8; 32])
            .await
            .expect_err("EvmRpcSafetyPlaneSink deve rejeitar 302");
        assert!(
            matches!(sink_err, BridgeError::RedirectRejected(302)),
            "esperado RedirectRejected(302) em sink, obtido: {sink_err:?}"
        );
        redirect_task.await.unwrap();
        evil_task.abort();
        assert!(
            !evil_hit.load(Ordering::SeqCst),
            "Policy::none() não pode seguir redirect"
        );

        // 3. Rejeita resposta acima de MAX_BRIDGE_RESPONSE_BYTES em ambos clientes.
        let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        let big_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = big_listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let oversized_len = MAX_BRIDGE_RESPONSE_BYTES + 64;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let chunk = vec![b' '; 64 * 1024];
                let mut remaining = oversized_len;
                while remaining > 0 {
                    let to_write = remaining.min(chunk.len());
                    if sock.write_all(&chunk[..to_write]).await.is_err() {
                        break;
                    }
                    remaining -= to_write;
                }
            }
        });

        let xclock_big =
            CosmWasmRpcXClockSource::new(format!("http://{big_addr}"), "juno1contract").unwrap();
        let xclock_big_err = xclock_big
            .fetch_heartbeat_state()
            .await
            .expect_err("CosmWasmRpcXClockSource deve rejeitar corpo oversized");
        assert!(
            matches!(
                xclock_big_err,
                BridgeError::ResponseTooLarge {
                    max_bytes: MAX_BRIDGE_RESPONSE_BYTES
                }
            ),
            "esperado ResponseTooLarge em xclock, obtido: {xclock_big_err:?}"
        );

        let sink_big =
            EvmRpcSafetyPlaneSink::new(format!("http://{big_addr}"), "0x1111", "0x2222").unwrap();
        let sink_big_err = sink_big
            .record_heartbeat(11, 1_700_000_001, [0xBBu8; 32])
            .await
            .expect_err("EvmRpcSafetyPlaneSink deve rejeitar corpo oversized");
        assert!(
            matches!(
                sink_big_err,
                BridgeError::ResponseTooLarge {
                    max_bytes: MAX_BRIDGE_RESPONSE_BYTES
                }
            ),
            "esperado ResponseTooLarge em sink, obtido: {sink_big_err:?}"
        );
        let _ = big_task.await;
    }

    struct ToggleableXClockSource {
        fail: AtomicBool,
    }

    #[async_trait]
    impl XClockSource for ToggleableXClockSource {
        async fn fetch_heartbeat_state(&self) -> Result<XClockHeartbeatState, BridgeError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(BridgeError::XClockQuery("erro simulado no x/clock".into()));
            }
            Ok(XClockHeartbeatState {
                tick_count: 0,
                last_block_height: 0,
                last_block_time: 0,
                last_hash: String::new(),
                unjail_count: 0,
                last_unjail_height: 0,
                last_unjail_time: 0,
            })
        }
    }

    struct NoopSafetyPlaneSink;

    #[async_trait]
    impl SafetyPlaneContractSink for NoopSafetyPlaneSink {
        async fn record_heartbeat(
            &self,
            juno_height: u64,
            juno_timestamp: u64,
            proof_hash: [u8; 32],
        ) -> Result<RecordHeartbeatReceipt, BridgeError> {
            Ok(RecordHeartbeatReceipt {
                juno_height,
                juno_timestamp,
                proof_hash_hex: hex::encode(proof_hash),
                calldata_hex: String::new(),
                tx_hash: "0x00".into(),
            })
        }
    }

    async fn http_get_readyz(addr: std::net::SocketAddr) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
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

    async fn wait_for_readyz(addr: std::net::SocketAddr, expected: u16) -> serde_json::Value {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let (status, body) = http_get_readyz(addr).await;
            if status == expected {
                return serde_json::from_str(&body).unwrap();
            }
            if std::time::Instant::now() >= deadline {
                panic!(
                    "timeout aguardando /readyz HTTP {expected}; último status={status}, body={body}"
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    #[tokio::test]
    async fn heartbeat_bridge_readyz_flips_503_on_relay_error() {
        let xclock = Arc::new(ToggleableXClockSource {
            fail: AtomicBool::new(false),
        });
        let contract = Arc::new(NoopSafetyPlaneSink);
        let bridge = Arc::new(HeartbeatBridge::new(
            "bridge-readyz-test",
            SigningKey::from_bytes(&[0x55u8; 32]),
            PathBuf::from("/tmp/nonexistent-safety-daemon.sock"),
            15_000,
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

        // Antes do primeiro ciclo de relay, /readyz deve responder HTTP 503.
        let (initial_status, initial_body) = http_get_readyz(addr).await;
        assert_eq!(
            initial_status, 503,
            "deve iniciar não pronto: {initial_body}"
        );
        let initial_json: serde_json::Value = serde_json::from_str(&initial_body).unwrap();
        assert_eq!(initial_json["ready"], false);
        assert_eq!(initial_json["components"]["heartbeat_relay"], "unavailable");

        let (loop_shutdown_tx, loop_shutdown_rx) = tokio::sync::watch::channel(false);
        let bridge_clone = Arc::clone(&bridge);
        let loop_ready = Arc::clone(&ready);
        let loop_handle = tokio::spawn(async move {
            run_bridge_loop(
                &bridge_clone,
                Duration::from_millis(50),
                None,
                loop_ready,
                loop_shutdown_rx,
            )
            .await;
        });

        // 1. Ciclo saudável (NoNewTick) -> HTTP 200.
        let ok_json = wait_for_readyz(addr, 200).await;
        assert_eq!(ok_json["ready"], true);
        assert_eq!(ok_json["components"]["heartbeat_relay"], "ready");

        // 2. Erro de relay -> HTTP 503 imediato.
        xclock.fail.store(true, Ordering::SeqCst);
        let err_json = wait_for_readyz(addr, 503).await;
        assert_eq!(err_json["ready"], false);
        assert_eq!(err_json["components"]["heartbeat_relay"], "unavailable");

        // 3. Recuperação -> HTTP 200, e shutdown -> HTTP 503.
        xclock.fail.store(false, Ordering::SeqCst);
        let recovered_json = wait_for_readyz(addr, 200).await;
        assert_eq!(recovered_json["ready"], true);

        let _ = loop_shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), loop_handle)
            .await
            .expect("run_bridge_loop deve encerrar no shutdown")
            .unwrap();

        let (shutdown_status, _) = http_get_readyz(addr).await;
        assert_eq!(
            shutdown_status, 503,
            "/readyz deve retornar HTTP 503 após shutdown do loop"
        );

        let _ = admin_shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), admin_handle).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rpc_clients_propagate_w3c_traceparent_and_tracestate() {
        use std::collections::HashMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tracing::Instrument;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-heartbeat-bridge-test", "info").await;
            })
            .await;

        let captured: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_clone = Arc::clone(&captured);
        let mock_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                let head = text.split("\r\n\r\n").next().unwrap_or("");
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                captured_clone.lock().unwrap().push(headers);

                let body = if request_line.starts_with("GET ") {
                    r#"{"data":{"tick_count":1,"last_block_height":42,"last_block_time":1700000000,"last_hash":"abc"}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"result":"0xdeadbeef"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent_tracestate = "arkhe=heartbeat-bridge-w3c";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), parent_tracestate.to_string());
        let parent_span = tracing::info_span!("test.heartbeat_bridge.w3c_headers");
        arkhe_telemetry::restore_parent(&parent_span, &incoming);

        let base_url = format!("http://{addr}");

        // 1. Verificar contrato de não-sobrescrita em `with_w3c_trace_headers`.
        {
            let _entered = parent_span.enter();
            let client = reqwest::Client::new();
            let explicit_tp = "00-11111111111111111111111111111111-2222222222222222-01";
            let built =
                with_w3c_trace_headers(client.post(&base_url).header("TraceParent", explicit_tp))
                    .build()
                    .expect("construir requisição com traceparent explícito");
            let tp_values: Vec<&str> = built
                .headers()
                .get_all("traceparent")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect();
            assert_eq!(
                tp_values,
                vec![explicit_tp],
                "with_w3c_trace_headers não deve sobrescrever nem duplicar traceparent explícito"
            );
            assert_eq!(
                built
                    .headers()
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok()),
                Some(parent_tracestate),
                "with_w3c_trace_headers deve injetar tracestate quando ausente"
            );
        }

        // 2. Exercitar ambos os pontos de saída RPC sob o span pai ativo.
        let xclock = CosmWasmRpcXClockSource::new(&base_url, "juno1contract").unwrap();
        xclock
            .fetch_heartbeat_state()
            .instrument(parent_span.clone())
            .await
            .expect("CosmWasmRpcXClockSource::fetch_heartbeat_state deve obter resposta 200");

        let sink = EvmRpcSafetyPlaneSink::new(&base_url, "0x1111", "0x2222").unwrap();
        sink.record_heartbeat(10, 1_700_000_000, [0xAAu8; 32])
            .instrument(parent_span)
            .await
            .expect("EvmRpcSafetyPlaneSink::record_heartbeat deve obter resposta 200");

        mock_task.await.unwrap();

        let recorded = captured.lock().unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "esperadas 2 requisições RPC capturadas no servidor mock"
        );
        let labels = [
            "CosmWasmRpcXClockSource::fetch_heartbeat_state",
            "EvmRpcSafetyPlaneSink::record_heartbeat",
        ];
        for (idx, label) in labels.iter().enumerate() {
            let headers = &recorded[idx];
            let tp = headers
                .get("traceparent")
                .unwrap_or_else(|| panic!("{label} deve propagar cabeçalho W3C traceparent"));
            let parts: Vec<&str> = tp.split('-').collect();
            assert_eq!(
                parts.len(),
                4,
                "{label}: traceparent W3C deve ter 4 segmentos, obtido: {tp}"
            );
            assert!(
                tp.starts_with(&format!("00-{parent_trace_id}-")),
                "{label}: traceparent deve preservar o trace_id pai, obtido: {tp}"
            );
            assert_eq!(
                headers.get("tracestate").map(String::as_str),
                Some(parent_tracestate),
                "{label}: tracestate deve preservar o contexto W3C pai"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn send_daemon_command_rejects_oversized_ipc_response_without_newline_fail_closed() {
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("arkhe-hb-ipc-limit-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("safety.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let (release_open_tx, release_open_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            // Caso 1: resposta excedente (MAX_HEARTBEAT_IPC_LINE_BYTES + 4096) sem '\n' e fechamento.
            let (mut stream1, _) = listener.accept().await.unwrap();
            let mut req1 = String::new();
            {
                let mut reader = BufReader::new(&mut stream1);
                let _ = reader.read_line(&mut req1).await;
            }
            let oversized = vec![b'a'; MAX_HEARTBEAT_IPC_LINE_BYTES + 4096];
            let _ = stream1.write_all(&oversized).await;
            let _ = stream1.shutdown().await;
            drop(stream1);

            // Caso 2: resposta excedente sem '\n' mantendo socket aberto (prova leitura limitada via take).
            let (mut stream2, _) = listener.accept().await.unwrap();
            let mut req2 = String::new();
            {
                let mut reader = BufReader::new(&mut stream2);
                let _ = reader.read_line(&mut req2).await;
            }
            let _ = stream2.write_all(&oversized).await;
            let _ = release_open_rx.await;
            drop(stream2);

            // Caso 3: resposta curta sem delimitador '\n' deve falhar fechado como DaemonIpc.
            let (mut stream3, _) = listener.accept().await.unwrap();
            let mut req3 = String::new();
            {
                let mut reader = BufReader::new(&mut stream3);
                let _ = reader.read_line(&mut req3).await;
            }
            let _ = stream3.write_all(br#"{"ok":true}"#).await;
            let _ = stream3.shutdown().await;
            drop(stream3);
        });

        let err1 = send_daemon_command(
            &sock_path,
            Duration::from_secs(2),
            &CanonicalSafetyCommand::Health,
        )
        .await
        .expect_err("resposta IPC excedente sem '\\n' deve falhar fechado");
        assert!(
            matches!(err1, BridgeError::DaemonIpc(ref msg) if !msg.contains("timeout")),
            "esperado BridgeError::DaemonIpc (sem timeout) para resposta excedente, obtido: {err1:?}"
        );

        let started = std::time::Instant::now();
        let err2 = send_daemon_command(
            &sock_path,
            Duration::from_secs(2),
            &CanonicalSafetyCommand::Health,
        )
        .await
        .expect_err("resposta IPC excedente em socket aberto deve falhar fechado sem aguardar EOF");
        let _ = release_open_tx.send(());
        assert!(
            matches!(err2, BridgeError::DaemonIpc(ref msg) if !msg.contains("timeout")),
            "esperado BridgeError::DaemonIpc imediato (sem timeout) com take(MAX+1), obtido: {err2:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "leitura IPC limitada não deve bloquear aguardando EOF/timeout; levou {:?}",
            started.elapsed()
        );

        let err3 = send_daemon_command(
            &sock_path,
            Duration::from_secs(2),
            &CanonicalSafetyCommand::Health,
        )
        .await
        .expect_err("resposta IPC sem delimitador '\\n' deve falhar fechado");
        assert!(
            matches!(err3, BridgeError::DaemonIpc(ref msg) if !msg.contains("timeout")),
            "esperado BridgeError::DaemonIpc para resposta sem '\\n', obtido: {err3:?}"
        );

        server_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
