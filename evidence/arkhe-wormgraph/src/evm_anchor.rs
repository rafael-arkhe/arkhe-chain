//! Ancoragem on-chain EVM para `CheckpointAnchor` em `WormGraphCheckpointAnchor.sol`.
//!
//! Compilado apenas quando a feature opcional `evm-anchor` está habilitada,
//! mantendo o build padrão do workspace Rust independente do cliente EVM.

use crate::regenerate::{AnchorError, CheckpointAnchor, CheckpointBinding};
use arkhe_core::Digest32;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::sync::Arc;
use std::time::Duration;

/// Limite máximo de corpo de resposta JSON-RPC EVM aceito (2 MiB).
pub const MAX_EVM_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_EVM_RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_EVM_RPC_TIMEOUT: Duration = Duration::from_secs(15);

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn is_forbidden_evm_ipv4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()
}

fn is_forbidden_evm_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data"
    ) {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => is_forbidden_evm_ipv4(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_evm_ipv4(mapped);
            }
            let segs = v6.segments();
            if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
                return true;
            }
            let is_v4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            if is_v4_compatible && (segs[6] != 0 || segs[7] > 1) {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_forbidden_evm_ipv4(v4);
            }
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_unspecified() || v6.is_multicast() || is_link_local
        }
        Err(_) => false,
    }
}

/// Valida o endpoint JSON-RPC EVM contra SSRF: rejeita `userinfo`, endereços
/// link-local (`169.254.0.0/16`, `fe80::/10`), endpoints de metadados
/// (`metadata.google.internal`, `fd00:ec2::254`) e `http://` não-loopback.
pub fn validate_evm_rpc_endpoint(raw: &str) -> Result<String, AnchorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AnchorError("endpoint JSON-RPC EVM vazio".into()));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| AnchorError(format!("endpoint JSON-RPC EVM inválido: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AnchorError(
            "endpoint JSON-RPC EVM não pode conter credenciais userinfo".into(),
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(AnchorError(
            "endpoint JSON-RPC EVM deve usar esquema https ou http (loopback)".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AnchorError("endpoint JSON-RPC EVM deve incluir host válido".into()))?;
    if is_forbidden_evm_host(host) {
        return Err(AnchorError(
            "endpoint JSON-RPC EVM bloqueado por proteção anti-SSRF (host proibido)".into(),
        ));
    }
    if scheme == "http" && !is_loopback_host(host) {
        return Err(AnchorError(
            "endpoint JSON-RPC EVM com http em texto claro só é permitido em loopback".into(),
        ));
    }
    Ok(parsed.to_string())
}

/// Configuração do cliente JSON-RPC para `WormGraphCheckpointAnchor.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmAnchorConfig {
    pub rpc_url: String,
    pub contract_address: [u8; 20],
    pub submitter_address: Option<[u8; 20]>,
    pub chain_id: Option<u64>,
    pub poll_interval_ms: u64,
    pub max_receipt_polls: usize,
}

impl EvmAnchorConfig {
    pub fn new(
        rpc_url: impl Into<String>,
        contract_address_hex: &str,
    ) -> Result<Self, AnchorError> {
        let raw_rpc_url = rpc_url.into();
        let validated_rpc_url = validate_evm_rpc_endpoint(&raw_rpc_url)?;
        let contract_address = parse_evm_address(contract_address_hex)?;
        Ok(Self {
            rpc_url: validated_rpc_url,
            contract_address,
            submitter_address: None,
            chain_id: None,
            poll_interval_ms: 100,
            max_receipt_polls: 100,
        })
    }

    pub fn with_submitter(mut self, submitter_hex: &str) -> Result<Self, AnchorError> {
        self.submitter_address = Some(parse_evm_address(submitter_hex)?);
        Ok(self)
    }

    pub fn with_chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = Some(chain_id);
        self
    }
}

/// Espelho Rust do `CheckpointRecord` armazenado em `WormGraphCheckpointAnchor.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainCheckpointRecord {
    pub leaf_count: u64,
    pub mmr_size: u64,
    pub mmr_root: Digest32,
    pub profile_digest: Digest32,
    pub covered_up_to: Digest32,
    pub action_gate_receipt_hash: Digest32,
    pub anchored_at: u64,
    pub submitter: [u8; 20],
}

/// Resultado de uma submissão on-chain bem-sucedida em `WormGraphCheckpointAnchor.sol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmAnchorSubmission {
    pub tx_hash: String,
    pub block_number: Option<u64>,
    pub newly_anchored: bool,
}

/// Transporte abstrato para leitura e escrita no contrato `WormGraphCheckpointAnchor.sol`.
#[async_trait]
pub trait EvmAnchorTransport: Send + Sync {
    async fn fetch_checkpoint(
        &self,
        tenant_id: &str,
        stream_id: &str,
        leaf_count: u64,
    ) -> Result<Option<OnChainCheckpointRecord>, AnchorError>;

    async fn submit_checkpoint(
        &self,
        binding: &CheckpointBinding,
        action_gate_receipt_hash: Digest32,
    ) -> Result<EvmAnchorSubmission, AnchorError>;
}

/// Implementação JSON-RPC (`eth_call`, `eth_sendTransaction`, `eth_getTransactionReceipt`)
/// compatível com Anvil e nós EVM padrão.
#[derive(Debug, Clone)]
pub struct JsonRpcEvmTransport {
    config: EvmAnchorConfig,
    http: reqwest::Client,
}

async fn read_evm_rpc_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, AnchorError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(AnchorError(format!(
                "resposta JSON-RPC EVM excedeu o limite de 2 MiB ({len} bytes > {max_bytes})"
            )));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AnchorError(format!("erro ao ler resposta JSON-RPC EVM: {e}")))?
    {
        let next_len = body.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(AnchorError(format!(
                "resposta JSON-RPC EVM excedeu o limite de 2 MiB ({next_len} bytes > {max_bytes})"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl JsonRpcEvmTransport {
    pub fn new(mut config: EvmAnchorConfig) -> Result<Self, AnchorError> {
        config.rpc_url = validate_evm_rpc_endpoint(&config.rpc_url)?;
        let connect_timeout = DEFAULT_EVM_RPC_CONNECT_TIMEOUT.min(DEFAULT_EVM_RPC_TIMEOUT);
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(DEFAULT_EVM_RPC_TIMEOUT)
            .build()
            .map_err(|e| AnchorError(format!("failed to build EVM HTTP client: {e}")))?;
        Ok(Self { config, http })
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, AnchorError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp = self
            .http
            .post(&self.config.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| AnchorError(format!("EVM JSON-RPC {method} request failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(AnchorError(format!(
                "EVM JSON-RPC {method} HTTP error {status}"
            )));
        }
        let raw = read_evm_rpc_body_bounded(resp, MAX_EVM_RPC_RESPONSE_BYTES).await?;
        let payload: Value = serde_json::from_slice(&raw)
            .map_err(|e| AnchorError(format!("EVM JSON-RPC {method} decode failed: {e}")))?;
        if let Some(err) = payload.get("error").filter(|v| !v.is_null()) {
            return Err(AnchorError(format!("EVM JSON-RPC {method} error: {err}")));
        }
        payload
            .get("result")
            .cloned()
            .ok_or_else(|| AnchorError(format!("EVM JSON-RPC {method} missing result")))
    }
}

#[async_trait]
impl EvmAnchorTransport for JsonRpcEvmTransport {
    async fn fetch_checkpoint(
        &self,
        tenant_id: &str,
        stream_id: &str,
        leaf_count: u64,
    ) -> Result<Option<OnChainCheckpointRecord>, AnchorError> {
        let calldata = encode_get_checkpoint_call(tenant_id, stream_id, leaf_count);
        let to = format!("0x{}", hex::encode(self.config.contract_address));
        let data = format!("0x{}", hex::encode(calldata));
        let result = self
            .rpc_call("eth_call", json!([{ "to": to, "data": data }, "latest"]))
            .await?;
        let raw_hex = result
            .as_str()
            .ok_or_else(|| AnchorError("eth_call result is not a hex string".into()))?;
        let bytes = decode_hex_prefixed(raw_hex)?;
        if bytes.is_empty() {
            return Ok(None);
        }
        let record = decode_checkpoint_record(&bytes)?;
        if record.leaf_count == 0 {
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn submit_checkpoint(
        &self,
        binding: &CheckpointBinding,
        action_gate_receipt_hash: Digest32,
    ) -> Result<EvmAnchorSubmission, AnchorError> {
        let submitter = self.config.submitter_address.ok_or_else(|| {
            AnchorError("submitter_address is required to submit checkpoints on-chain".into())
        })?;
        let calldata = encode_anchor_checkpoint_call(binding, action_gate_receipt_hash);
        let from = format!("0x{}", hex::encode(submitter));
        let to = format!("0x{}", hex::encode(self.config.contract_address));
        let data = format!("0x{}", hex::encode(calldata));

        let tx_val = self
            .rpc_call(
                "eth_sendTransaction",
                json!([{
                    "from": from,
                    "to": to,
                    "data": data,
                }]),
            )
            .await?;
        let tx_hash = tx_val
            .as_str()
            .ok_or_else(|| AnchorError("eth_sendTransaction did not return tx hash".into()))?
            .to_string();

        let poll_delay = Duration::from_millis(self.config.poll_interval_ms.max(10));
        for _ in 0..self.config.max_receipt_polls.max(1) {
            let receipt = self
                .rpc_call("eth_getTransactionReceipt", json!([tx_hash]))
                .await?;
            if receipt.is_null() {
                tokio::time::sleep(poll_delay).await;
                continue;
            }
            let status_hex = receipt
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("0x0");
            if status_hex != "0x1" {
                return Err(AnchorError(format!(
                    "on-chain anchorCheckpoint transaction reverted: {tx_hash}"
                )));
            }
            let block_number = receipt
                .get("blockNumber")
                .and_then(Value::as_str)
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
            let logs_count = receipt
                .get("logs")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            return Ok(EvmAnchorSubmission {
                tx_hash,
                block_number,
                newly_anchored: logs_count > 0,
            });
        }

        Err(AnchorError(format!(
            "timed out waiting for transaction receipt: {tx_hash}"
        )))
    }
}

/// Implementação EVM on-chain do trait `CheckpointAnchor`.
#[derive(Clone)]
pub struct EvmCheckpointAnchor {
    transport: Arc<dyn EvmAnchorTransport>,
}

impl std::fmt::Debug for EvmCheckpointAnchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvmCheckpointAnchor").finish()
    }
}

impl EvmCheckpointAnchor {
    pub fn new_json_rpc(config: EvmAnchorConfig) -> Result<Self, AnchorError> {
        let transport = JsonRpcEvmTransport::new(config)?;
        Ok(Self {
            transport: Arc::new(transport),
        })
    }

    pub fn with_transport(transport: Arc<dyn EvmAnchorTransport>) -> Self {
        Self { transport }
    }

    /// Valida e submete um `CheckpointBinding` para `WormGraphCheckpointAnchor.sol`.
    pub async fn submit(
        &self,
        checkpoint: &CheckpointBinding,
        action_gate_receipt_hash: Digest32,
    ) -> Result<EvmAnchorSubmission, AnchorError> {
        checkpoint
            .validate()
            .map_err(|reason| AnchorError(format!("invalid checkpoint binding: {reason:?}")))?;
        self.transport
            .submit_checkpoint(checkpoint, action_gate_receipt_hash)
            .await
    }

    /// Consulta diretamente o registro on-chain de um checkpoint.
    pub async fn fetch(
        &self,
        tenant_id: &str,
        stream_id: &str,
        leaf_count: u64,
    ) -> Result<Option<OnChainCheckpointRecord>, AnchorError> {
        self.transport
            .fetch_checkpoint(tenant_id, stream_id, leaf_count)
            .await
    }
}

#[async_trait]
impl CheckpointAnchor for EvmCheckpointAnchor {
    async fn verify(&self, checkpoint: &CheckpointBinding) -> Result<(), AnchorError> {
        checkpoint
            .validate()
            .map_err(|reason| AnchorError(format!("invalid checkpoint binding: {reason:?}")))?;

        let on_chain = self
            .transport
            .fetch_checkpoint(
                &checkpoint.tenant_id,
                &checkpoint.stream_id,
                checkpoint.leaf_count,
            )
            .await?
            .ok_or_else(|| {
                AnchorError(format!(
                    "on-chain checkpoint missing for tenant={} stream={} leaf_count={}",
                    checkpoint.tenant_id, checkpoint.stream_id, checkpoint.leaf_count
                ))
            })?;

        if on_chain.leaf_count != checkpoint.leaf_count {
            return Err(AnchorError(format!(
                "on-chain leaf_count mismatch: expected {}, got {}",
                checkpoint.leaf_count, on_chain.leaf_count
            )));
        }
        if on_chain.mmr_size != checkpoint.mmr_size {
            return Err(AnchorError(format!(
                "on-chain mmr_size mismatch: expected {}, got {}",
                checkpoint.mmr_size, on_chain.mmr_size
            )));
        }
        if on_chain.mmr_root != checkpoint.root {
            return Err(AnchorError(format!(
                "on-chain mmr_root mismatch: expected {}, got {}",
                checkpoint.root.to_hex(),
                on_chain.mmr_root.to_hex()
            )));
        }
        if on_chain.profile_digest != checkpoint.profile_digest {
            return Err(AnchorError(format!(
                "on-chain profile_digest mismatch: expected {}, got {}",
                checkpoint.profile_digest.to_hex(),
                on_chain.profile_digest.to_hex()
            )));
        }
        if on_chain.covered_up_to != checkpoint.covered_up_to {
            return Err(AnchorError(format!(
                "on-chain covered_up_to mismatch: expected {}, got {}",
                checkpoint.covered_up_to.to_hex(),
                on_chain.covered_up_to.to_hex()
            )));
        }

        Ok(())
    }
}

/// Calcula `keccak256(bytes)` no formato padrão EVM.
pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Calcula o seletor ABI de 4 bytes para uma assinatura Solidity.
pub fn function_selector(signature: &str) -> [u8; 4] {
    let digest = keccak256(signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

fn abi_encode_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&value.to_be_bytes());
    word
}

/// Codifica chamada ABI para `getCheckpoint(bytes32,bytes32,uint64)`.
pub fn encode_get_checkpoint_call(tenant_id: &str, stream_id: &str, leaf_count: u64) -> Vec<u8> {
    let selector = function_selector("getCheckpoint(bytes32,bytes32,uint64)");
    let tenant_hash = keccak256(tenant_id.as_bytes());
    let stream_hash = keccak256(stream_id.as_bytes());

    let mut out = Vec::with_capacity(4 + 32 * 3);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&tenant_hash);
    out.extend_from_slice(&stream_hash);
    out.extend_from_slice(&abi_encode_u64(leaf_count));
    out
}

/// Codifica chamada ABI para
/// `anchorCheckpoint(bytes32,bytes32,uint64,uint64,bytes32,bytes32,bytes32,bytes32)`.
pub fn encode_anchor_checkpoint_call(
    binding: &CheckpointBinding,
    action_gate_receipt_hash: Digest32,
) -> Vec<u8> {
    let selector = function_selector(
        "anchorCheckpoint(bytes32,bytes32,uint64,uint64,bytes32,bytes32,bytes32,bytes32)",
    );
    let tenant_hash = keccak256(binding.tenant_id.as_bytes());
    let stream_hash = keccak256(binding.stream_id.as_bytes());

    let mut out = Vec::with_capacity(4 + 32 * 8);
    out.extend_from_slice(&selector);
    out.extend_from_slice(&tenant_hash);
    out.extend_from_slice(&stream_hash);
    out.extend_from_slice(&abi_encode_u64(binding.leaf_count));
    out.extend_from_slice(&abi_encode_u64(binding.mmr_size));
    out.extend_from_slice(&binding.root.0);
    out.extend_from_slice(&binding.profile_digest.0);
    out.extend_from_slice(&binding.covered_up_to.0);
    out.extend_from_slice(&action_gate_receipt_hash.0);
    out
}

/// Decodifica a tupla estática de 8 palavras retornada por `getCheckpoint(...)`.
pub fn decode_checkpoint_record(raw: &[u8]) -> Result<OnChainCheckpointRecord, AnchorError> {
    if raw.len() != 32 * 8 {
        return Err(AnchorError(format!(
            "unexpected CheckpointRecord ABI length: expected 256 bytes, got {}",
            raw.len()
        )));
    }
    let word = |idx: usize| -> &[u8] { &raw[idx * 32..(idx + 1) * 32] };
    let u64_from_word = |w: &[u8]| -> Result<u64, AnchorError> {
        if w[..24].iter().any(|&b| b != 0) {
            return Err(AnchorError("u64 overflow in ABI word".into()));
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&w[24..32]);
        Ok(u64::from_be_bytes(buf))
    };
    let digest_from_word = |w: &[u8]| -> Digest32 {
        let mut buf = [0u8; 32];
        buf.copy_from_slice(w);
        Digest32(buf)
    };
    let mut submitter = [0u8; 20];
    submitter.copy_from_slice(&word(7)[12..32]);

    Ok(OnChainCheckpointRecord {
        leaf_count: u64_from_word(word(0))?,
        mmr_size: u64_from_word(word(1))?,
        mmr_root: digest_from_word(word(2)),
        profile_digest: digest_from_word(word(3)),
        covered_up_to: digest_from_word(word(4)),
        action_gate_receipt_hash: digest_from_word(word(5)),
        anchored_at: u64_from_word(word(6))?,
        submitter,
    })
}

pub fn parse_evm_address(hex_str: &str) -> Result<[u8; 20], AnchorError> {
    let bytes = decode_hex_prefixed(hex_str)?;
    if bytes.len() != 20 {
        return Err(AnchorError(format!(
            "invalid EVM address length: expected 20 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_hex_prefixed(hex_str: &str) -> Result<Vec<u8>, AnchorError> {
    let trimmed = hex_str
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    hex::decode(trimmed).map_err(|e| AnchorError(format!("invalid hex string: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const SAMPLE_CONTRACT: &str = "0x1111111111111111111111111111111111111111";

    #[test]
    fn evm_anchor_rejects_ssrf_and_insecure_rpc_urls() {
        let forbidden = [
            "",
            "   ",
            "not-a-url",
            "ftp://rpc.arkhe.test",
            "http://rpc.arkhe.test",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/rpc",
            "https://[::ffff:169.254.169.254]/rpc",
            "https://[fe80::1]/rpc",
            "https://[fd00:ec2::254]/rpc",
            "https://0.0.0.0/rpc",
            "https://[::]/rpc",
            "https://metadata.google.internal/rpc",
            "https://user:pass@rpc.arkhe.test",
        ];

        for raw in forbidden {
            assert!(
                EvmAnchorConfig::new(raw, SAMPLE_CONTRACT).is_err(),
                "EvmAnchorConfig::new deve rejeitar rpc_url inseguro/SSRF: {raw}"
            );
            let bypassed = EvmAnchorConfig {
                rpc_url: raw.to_string(),
                contract_address: [0x11; 20],
                submitter_address: None,
                chain_id: None,
                poll_interval_ms: 100,
                max_receipt_polls: 1,
            };
            assert!(
                JsonRpcEvmTransport::new(bypassed).is_err(),
                "JsonRpcEvmTransport::new deve rejeitar rpc_url inseguro/SSRF: {raw}"
            );
        }

        for allowed in [
            "https://rpc.arkhe.test/",
            "http://127.0.0.1:8545/",
            "http://localhost:8545/",
        ] {
            let cfg = EvmAnchorConfig::new(allowed, SAMPLE_CONTRACT)
                .unwrap_or_else(|e| panic!("rpc_url válido '{allowed}' deve ser aceito: {e:?}"));
            assert!(JsonRpcEvmTransport::new(cfg).is_ok());
        }
    }

    #[tokio::test]
    async fn evm_anchor_blocks_http_redirects_with_policy_none() {
        let leak_hits = Arc::new(AtomicUsize::new(0));
        let leak_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let leak_addr = leak_listener.local_addr().unwrap();
        let leak_hits_srv = Arc::clone(&leak_hits);
        let leak_handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = leak_listener.accept().await {
                leak_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = redir_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{leak_addr}/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let cfg = EvmAnchorConfig::new(format!("http://{redir_addr}"), SAMPLE_CONTRACT)
            .expect("config loopback válida");
        let transport = JsonRpcEvmTransport::new(cfg).expect("transporte loopback válido");
        let err = transport
            .fetch_checkpoint("tenant-a", "stream-1", 1)
            .await
            .expect_err("JsonRpcEvmTransport não pode seguir redirecionamento HTTP 302");
        assert!(
            err.0.contains("302"),
            "erro esperado com HTTP 302, obtido: {err:?}"
        );
        assert_eq!(
            leak_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() deve impedir qualquer acesso ao destino do redirecionamento"
        );

        redir_handle.abort();
        leak_handle.abort();
    }

    #[tokio::test]
    async fn evm_anchor_rejects_rpc_response_exceeding_2mib_cap() {
        // 1. Resposta com Content-Length > 2 MiB
        let cl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cl_addr = cl_listener.local_addr().unwrap();
        let cl_handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = cl_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let oversized = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x{}\"}}",
                    "a".repeat(MAX_EVM_RPC_RESPONSE_BYTES + 1024)
                );
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    oversized.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(oversized.as_bytes()).await;
            }
        });

        let cfg_cl = EvmAnchorConfig::new(format!("http://{cl_addr}"), SAMPLE_CONTRACT)
            .expect("config loopback válida");
        let transport_cl = JsonRpcEvmTransport::new(cfg_cl).expect("transporte loopback válido");
        let err_cl = transport_cl
            .fetch_checkpoint("tenant-a", "stream-1", 1)
            .await
            .expect_err("resposta com Content-Length > 2 MiB deve ser rejeitada");
        assert!(
            err_cl.0.contains("2 MiB") || err_cl.0.contains("limite"),
            "erro esperado de limite de 2 MiB (Content-Length), obtido: {err_cl:?}"
        );
        cl_handle.abort();

        // 2. Resposta chunked (sem Content-Length) > 2 MiB
        let chunked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chunked_addr = chunked_listener.local_addr().unwrap();
        let chunked_handle = tokio::spawn(async move {
            if let Ok((mut stream, _)) = chunked_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let chunk = vec![b'A'; 64 * 1024];
                let chunk_header = format!("{:x}\r\n", chunk.len());
                for _ in 0..33 {
                    if stream.write_all(chunk_header.as_bytes()).await.is_err() {
                        break;
                    }
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                    if stream.write_all(b"\r\n").await.is_err() {
                        break;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
            }
        });

        let cfg_chunked = EvmAnchorConfig::new(format!("http://{chunked_addr}"), SAMPLE_CONTRACT)
            .expect("config loopback válida");
        let transport_chunked =
            JsonRpcEvmTransport::new(cfg_chunked).expect("transporte loopback válido");
        let err_chunked = transport_chunked
            .fetch_checkpoint("tenant-a", "stream-1", 1)
            .await
            .expect_err("resposta chunked > 2 MiB deve ser rejeitada");
        assert!(
            err_chunked.0.contains("2 MiB") || err_chunked.0.contains("limite"),
            "erro esperado de limite de 2 MiB (chunked), obtido: {err_chunked:?}"
        );
        chunked_handle.abort();
    }
}
