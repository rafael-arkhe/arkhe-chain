//! Cliente on-chain do runtime Arkhe para os contratos canônicos AGIEVM (EVM/Anvil)
//! e para ancoragem de raízes MMR no programa Anchor `arkhe-verify` (Solana).

#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// Timeout padrão de conexão TCP/TLS para chamadas JSON-RPC EVM/Solana.
pub const DEFAULT_RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout padrão total para chamadas JSON-RPC EVM/Solana.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(15);
/// Tamanho máximo aceito para o corpo JSON-RPC (1 MiB).
pub const MAX_RPC_RESPONSE_BYTES: usize = 1024 * 1024;

/// ID canônico do programa Anchor `arkhe-verify` na Solana (`arkhe-solana/programs/arkhe-verify/src/lib.rs`).
pub const ARKHE_VERIFY_PROGRAM_ID: &str = "85bCURXZaXqGuFG6iwAUVnjexm5FwNZwUj9odzUAJwaY";

/// Seed PDA canônica da conta singleton `MmrRootCheckpoint` em `arkhe-verify`.
pub const MMR_ROOT_SEED: &[u8] = b"mmr_root";

/// Status canônico de ciclo de vida de esquema de prova em `ProofSchemeRouter.sol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProofSchemeStatus {
    Unregistered = 0,
    Active = 1,
    Deprecated = 2,
    Revoked = 3,
}

// Seletores ABI de 4 bytes verificados contra `cast sig`.
const SEL_SET_GOVERNANCE: [u8; 4] = [0xab, 0x03, 0x3e, 0xa9]; // setGovernance(address)
const SEL_PIN_SKILL: [u8; 4] = [0x2c, 0x27, 0xb0, 0x8f]; // pinSkill(bytes32,bytes32)
const SEL_REVOKE_SKILL: [u8; 4] = [0x61, 0x5e, 0xf4, 0x28]; // revokeSkill(bytes32)
const SEL_VERIFY_SKILL: [u8; 4] = [0x37, 0x3d, 0x8e, 0x40]; // verifySkill(bytes32,bytes32)
const SEL_IS_STAGE0_STUB: [u8; 4] = [0x2f, 0x86, 0x3c, 0xe8]; // IS_STAGE0_STUB()
const SEL_SET_HEARTBEAT_CONFIG: [u8; 4] = [0x90, 0x80, 0x0f, 0x69]; // setHeartbeatConfig(bool,uint64)
const SEL_SET_HEARTBEAT_RELAYER: [u8; 4] = [0x01, 0x0b, 0x7b, 0x3f]; // setHeartbeatRelayer(address)
const SEL_RECORD_HEARTBEAT: [u8; 4] = [0x59, 0xd3, 0xb0, 0x17]; // recordHeartbeat(uint64,uint64,bytes32)
const SEL_IS_HEARTBEAT_FRESH: [u8; 4] = [0xc6, 0x24, 0x87, 0x7e]; // isHeartbeatFresh()
const SEL_SET_PINNED_MEASUREMENT: [u8; 4] = [0xce, 0xb3, 0x25, 0x48]; // setPinnedMeasurement(bytes32,bool)
const SEL_PINNED_MEASUREMENTS: [u8; 4] = [0xb8, 0xaf, 0x46, 0x09]; // pinnedMeasurements(bytes32)
const SEL_MAX_ATTESTATION_AGE: [u8; 4] = [0xcc, 0x83, 0x86, 0x05]; // maxAttestationAgeSecs()
const SEL_SET_SCHEME_POLICY: [u8; 4] = [0x91, 0x49, 0x0e, 0xf1]; // setSchemePolicy(bytes32,uint8,uint64,bool)
const SEL_EVALUATE_SCHEME_POLICY: [u8; 4] = [0xe4, 0x59, 0x6a, 0xb3]; // evaluateSchemePolicy(bytes32)
const SEL_LAST_NONCE: [u8; 4] = [0xca, 0x7d, 0xb8, 0x30]; // lastNonce(bytes32)
const SEL_SAFETY_PLANE: [u8; 4] = [0x6b, 0x10, 0xa6, 0xdc]; // safetyPlane()
const SEL_POLICY_REGISTRY: [u8; 4] = [0x1c, 0x4d, 0xd7, 0xd0]; // policyRegistry()
const SEL_SET_POLICY_REGISTRY: [u8; 4] = [0xe0, 0x15, 0xc8, 0x5d]; // setPolicyRegistry(address)
const SEL_PROOF_SCHEME_ROUTER: [u8; 4] = [0x23, 0x94, 0x5a, 0xa5]; // proofSchemeRouter()
const SEL_SET_PROOF_SCHEME_ROUTER: [u8; 4] = [0x79, 0x85, 0x9f, 0x14]; // setProofSchemeRouter(address)
const SEL_TEE_ATTESTATION_VERIFIER: [u8; 4] = [0xe5, 0x1c, 0xcc, 0xc4]; // teeAttestationVerifier()
const SEL_SET_TEE_ATTESTATION_VERIFIER: [u8; 4] = [0x59, 0xe6, 0xc0, 0x35]; // setTeeAttestationVerifier(address)

/// Endereço EVM canônico de 20 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvmAddress(pub [u8; 20]);

impl EvmAddress {
    /// Decodifica um endereço hexadecimal (`0x...` ou 40 dígitos hex).
    pub fn from_hex(raw: &str) -> Result<Self, OnchainClientError> {
        let stripped = raw
            .strip_prefix("0x")
            .or_else(|| raw.strip_prefix("0X"))
            .unwrap_or(raw);
        let bytes = hex::decode(stripped)
            .map_err(|e| OnchainClientError::InvalidHex(format!("endereço EVM inválido: {e}")))?;
        if bytes.len() != 20 {
            return Err(OnchainClientError::InvalidHex(format!(
                "endereço EVM deve ter 20 bytes, recebido {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }

    /// Formata o endereço em hexadecimal com prefixo `0x`.
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }
}

/// Conjunto de endereços dos cinco contratos canônicos AGIEVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgievmContractAddresses {
    pub action_gate: EvmAddress,
    pub safety_plane: EvmAddress,
    pub aegis_policy_registry: EvmAddress,
    pub wavs_sgx_tee_verifier: EvmAddress,
    pub proof_scheme_router: EvmAddress,
}

/// Recibo simplificado de transação EVM retornado por `eth_getTransactionReceipt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmTxReceipt {
    pub transaction_hash: [u8; 32],
    pub status_ok: bool,
    pub contract_address: Option<EvmAddress>,
    pub block_number: u64,
}

/// Erros fail-closed do cliente on-chain EVM/Solana.
#[derive(Debug, thiserror::Error)]
pub enum OnchainClientError {
    #[error("erro de transporte HTTP JSON-RPC: {0}")]
    Transport(String),
    #[error("erro retornado pelo nó JSON-RPC ({code}): {message}")]
    RpcError { code: i64, message: String },
    #[error("resposta JSON-RPC ausente ou inválida: {0}")]
    InvalidResponse(String),
    #[error("hexadecimal inválido: {0}")]
    InvalidHex(String),
    #[error("decodificação ABI inválida: {0}")]
    AbiDecode(String),
    #[error("transação revertida on-chain: {0}")]
    TransactionReverted(String),
    #[error("validação de ancoragem MMR Solana rejeitada: {0}")]
    MmrAnchor(#[from] MmrAnchorError),
    #[error("URL de endpoint RPC inválida: {0}")]
    InvalidEndpointUrl(String),
    #[error("redirecionamento HTTP rejeitado (status {0})")]
    RedirectRejected(u16),
    #[error("resposta HTTP excede o limite de {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
}

/// Erros fail-closed de validação para atualização de raiz MMR no `arkhe-verify` (Solana),
/// espelhando `arkhe-solana/programs/arkhe-verify/src/lib.rs:L55-L80`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MmrAnchorError {
    #[error("raiz MMR zerada não é permitida (InvalidMmrRoot)")]
    InvalidMmrRoot,
    #[error("contagem de folhas deve ser > 0 (InvalidLeafCount)")]
    InvalidLeafCount,
    #[error("autoridade de raiz não autorizada ou zerada (UnauthorizedRootAuthority)")]
    UnauthorizedRootAuthority,
    #[error("contagem de folhas não-monotônica: atual={existing}, proposta={proposed} (NonMonotonicLeafCount)")]
    NonMonotonicLeafCount { existing: u64, proposed: u64 },
}

/// Instrução Anchor serializada para `arkhe-verify::update_mmr_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolanaMmrAnchorInstruction {
    pub program_id: String,
    pub mmr_root_seed: Vec<u8>,
    pub authority: [u8; 32],
    pub root: [u8; 32],
    pub leaf_count: u64,
    /// Payload canônico Anchor: `discriminator[8] || root[32] || leaf_count_le[8]` (48 bytes).
    pub data: Vec<u8>,
}

/// Cliente JSON-RPC assíncrono para os contratos canônicos AGIEVM.
#[derive(Debug, Clone)]
pub struct AgievmOnchainClient {
    rpc_url: String,
    http: reqwest::Client,
    addresses: AgievmContractAddresses,
}

#[derive(Debug, Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse {
    result: Option<serde_json::Value>,
    error: Option<JsonRpcErrorObj>,
}

fn validate_rpc_url(raw: &str) -> Result<String, OnchainClientError> {
    arkhe_core::egress::validate_rpc_or_http_endpoint(raw, true)
        .map(|_| raw.trim().to_string())
        .map_err(|e| OnchainClientError::InvalidEndpointUrl(e.to_string()))
}

fn build_rpc_http_client() -> Result<reqwest::Client, OnchainClientError> {
    arkhe_core::egress::build_hardened_http_client(
        DEFAULT_RPC_TIMEOUT,
        DEFAULT_RPC_CONNECT_TIMEOUT,
        true,
    )
    .map_err(|e| OnchainClientError::Transport(e.to_string()))
}

async fn read_rpc_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, OnchainClientError> {
    let status = resp.status();
    if status.is_redirection() {
        return Err(OnchainClientError::RedirectRejected(status.as_u16()));
    }
    if !status.is_success() {
        return Err(OnchainClientError::Transport(format!(
            "HTTP {status} ao consultar endpoint JSON-RPC"
        )));
    }
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(OnchainClientError::ResponseTooLarge { max_bytes });
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| OnchainClientError::InvalidResponse(e.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(OnchainClientError::ResponseTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl AgievmOnchainClient {
    /// Cria um cliente apontando para um endpoint JSON-RPC EVM (ex.: Anvil ou Arbitrum).
    pub fn new(
        rpc_url: impl Into<String>,
        addresses: AgievmContractAddresses,
    ) -> Result<Self, OnchainClientError> {
        let rpc_url = validate_rpc_url(&rpc_url.into())?;
        let http = build_rpc_http_client()?;
        Ok(Self {
            rpc_url,
            http,
            addresses,
        })
    }

    /// Retorna os endereços dos contratos AGIEVM configurados.
    pub fn addresses(&self) -> AgievmContractAddresses {
        self.addresses
    }

    /// Executa uma chamada JSON-RPC genérica em modo fail-closed.
    async fn rpc_call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, OnchainClientError> {
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method,
            params,
        };
        let http_req = self.http.post(&self.rpc_url).json(&req);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            http_req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| OnchainClientError::Transport(e.to_string()))?;
        let body = read_rpc_body_bounded(resp, MAX_RPC_RESPONSE_BYTES).await?;
        let parsed: JsonRpcResponse = serde_json::from_slice(&body)
            .map_err(|e| OnchainClientError::InvalidResponse(e.to_string()))?;
        if let Some(err) = parsed.error {
            return Err(OnchainClientError::RpcError {
                code: err.code,
                message: err.message,
            });
        }
        Ok(parsed.result.unwrap_or(serde_json::Value::Null))
    }

    /// Retorna o `chain_id` do nó EVM conectado.
    pub async fn eth_chain_id(&self) -> Result<u64, OnchainClientError> {
        let val = self.rpc_call("eth_chainId", serde_json::json!([])).await?;
        parse_hex_u64(val.as_str().ok_or_else(|| {
            OnchainClientError::InvalidResponse("eth_chainId não é string".into())
        })?)
    }

    /// Lista contas desbloqueadas no nó (útil em Anvil local).
    pub async fn eth_accounts(&self) -> Result<Vec<EvmAddress>, OnchainClientError> {
        let val = self.rpc_call("eth_accounts", serde_json::json!([])).await?;
        let arr = val.as_array().ok_or_else(|| {
            OnchainClientError::InvalidResponse("eth_accounts não é array".into())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or_else(|| {
                OnchainClientError::InvalidResponse("conta em eth_accounts não é string".into())
            })?;
            out.push(EvmAddress::from_hex(s)?);
        }
        Ok(out)
    }

    /// Executa `eth_call` (somente leitura) em um contrato alvo.
    pub async fn eth_call(
        &self,
        to: EvmAddress,
        calldata: &[u8],
    ) -> Result<Vec<u8>, OnchainClientError> {
        let val = self
            .rpc_call(
                "eth_call",
                serde_json::json!([
                    {
                        "to": to.to_hex(),
                        "data": format!("0x{}", hex::encode(calldata))
                    },
                    "latest"
                ]),
            )
            .await?;
        let hex_str = val.as_str().ok_or_else(|| {
            OnchainClientError::InvalidResponse("eth_call não retornou string".into())
        })?;
        decode_hex_bytes(hex_str)
    }

    /// Envia uma transação via `eth_sendTransaction` e valida o recibo minerado (fail-closed em revert).
    pub async fn eth_send_transaction(
        &self,
        from: EvmAddress,
        to: Option<EvmAddress>,
        data: &[u8],
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut tx = serde_json::Map::new();
        tx.insert("from".into(), serde_json::Value::String(from.to_hex()));
        if let Some(target) = to {
            tx.insert("to".into(), serde_json::Value::String(target.to_hex()));
        }
        tx.insert(
            "data".into(),
            serde_json::Value::String(format!("0x{}", hex::encode(data))),
        );
        tx.insert("gas".into(), serde_json::Value::String("0x7a1200".into())); // 8_000_000

        let val = self
            .rpc_call(
                "eth_sendTransaction",
                serde_json::Value::Array(vec![serde_json::Value::Object(tx)]),
            )
            .await?;
        let tx_hash_hex = val.as_str().ok_or_else(|| {
            OnchainClientError::InvalidResponse("eth_sendTransaction não retornou hash".into())
        })?;
        let receipt = self.wait_for_receipt(tx_hash_hex).await?;
        if !receipt.status_ok {
            return Err(OnchainClientError::TransactionReverted(
                tx_hash_hex.to_string(),
            ));
        }
        Ok(receipt)
    }

    /// Aguarda o recibo de uma transação minerada.
    async fn wait_for_receipt(
        &self,
        tx_hash_hex: &str,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        for _ in 0..40 {
            let val = self
                .rpc_call(
                    "eth_getTransactionReceipt",
                    serde_json::json!([tx_hash_hex]),
                )
                .await?;
            if val.is_null() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
            let status_hex = val.get("status").and_then(|v| v.as_str()).ok_or_else(|| {
                OnchainClientError::InvalidResponse("status ausente no recibo".into())
            })?;
            let status_ok = parse_hex_u64(status_hex)? == 1;
            let block_hex = val
                .get("blockNumber")
                .and_then(|v| v.as_str())
                .unwrap_or("0x0");
            let block_number = parse_hex_u64(block_hex)?;
            let contract_address = match val.get("contractAddress").and_then(|v| v.as_str()) {
                Some(addr) if !addr.is_empty() => Some(EvmAddress::from_hex(addr)?),
                _ => None,
            };
            let hash_bytes = decode_hex_bytes(tx_hash_hex)?;
            if hash_bytes.len() != 32 {
                return Err(OnchainClientError::InvalidHex(
                    "hash de transação deve ter 32 bytes".into(),
                ));
            }
            let mut transaction_hash = [0u8; 32];
            transaction_hash.copy_from_slice(&hash_bytes);
            return Ok(EvmTxReceipt {
                transaction_hash,
                status_ok,
                contract_address,
                block_number,
            });
        }
        Err(OnchainClientError::InvalidResponse(format!(
            "timeout aguardando recibo de {tx_hash_hex}"
        )))
    }

    /// Faz deploy de bytecode EVM (com argumentos ABI opcionais concatenados) e retorna o endereço criado.
    pub async fn deploy_contract(
        &self,
        from: EvmAddress,
        init_code: &[u8],
    ) -> Result<EvmAddress, OnchainClientError> {
        let receipt = self.eth_send_transaction(from, None, init_code).await?;
        receipt.contract_address.ok_or_else(|| {
            OnchainClientError::InvalidResponse("recibo de deploy sem contractAddress".into())
        })
    }

    // -------------------------------------------------------------------------
    // AegisPolicyRegistry
    // -------------------------------------------------------------------------

    /// Configura o endereço de governança em `AegisPolicyRegistry.setGovernance(address)`.
    pub async fn set_policy_governance(
        &self,
        from: EvmAddress,
        new_governance: EvmAddress,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_SET_GOVERNANCE);
        data.extend_from_slice(&encode_address(new_governance));
        self.eth_send_transaction(from, Some(self.addresses.aegis_policy_registry), &data)
            .await
    }

    /// Fixa um skill no `AegisPolicyRegistry.pinSkill(bytes32,bytes32)`.
    pub async fn pin_skill(
        &self,
        from: EvmAddress,
        skill_id: [u8; 32],
        skill_hash: [u8; 32],
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&SEL_PIN_SKILL);
        data.extend_from_slice(&skill_id);
        data.extend_from_slice(&skill_hash);
        self.eth_send_transaction(from, Some(self.addresses.aegis_policy_registry), &data)
            .await
    }

    /// Revoga um skill no `AegisPolicyRegistry.revokeSkill(bytes32)`.
    pub async fn revoke_skill(
        &self,
        from: EvmAddress,
        skill_id: [u8; 32],
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_REVOKE_SKILL);
        data.extend_from_slice(&skill_id);
        self.eth_send_transaction(from, Some(self.addresses.aegis_policy_registry), &data)
            .await
    }

    /// Avalia um skill via `AegisPolicyRegistry.verifySkill(bytes32,bytes32) -> (bool, bytes32)`.
    pub async fn evaluate_skill(
        &self,
        skill_id: [u8; 32],
        skill_hash: [u8; 32],
    ) -> Result<(bool, [u8; 32]), OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&SEL_VERIFY_SKILL);
        data.extend_from_slice(&skill_id);
        data.extend_from_slice(&skill_hash);
        let raw = self
            .eth_call(self.addresses.aegis_policy_registry, &data)
            .await?;
        decode_bool_bytes32(&raw)
    }

    // -------------------------------------------------------------------------
    // SafetyPlane
    // -------------------------------------------------------------------------

    /// Confirma que `SafetyPlane.IS_STAGE0_STUB()` retorna `false` em produção.
    pub async fn safety_plane_is_stage0_stub(&self) -> Result<bool, OnchainClientError> {
        let raw = self
            .eth_call(self.addresses.safety_plane, &SEL_IS_STAGE0_STUB)
            .await?;
        decode_bool(&raw)
    }

    /// Configura o TTL do heartbeat em `SafetyPlane.setHeartbeatConfig(bool,uint64)`.
    pub async fn set_heartbeat_config(
        &self,
        from: EvmAddress,
        enforced: bool,
        ttl_seconds: u64,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&SEL_SET_HEARTBEAT_CONFIG);
        data.extend_from_slice(&encode_bool(enforced));
        data.extend_from_slice(&encode_u64(ttl_seconds));
        self.eth_send_transaction(from, Some(self.addresses.safety_plane), &data)
            .await
    }

    /// Configura o relayer autorizado em `SafetyPlane.setHeartbeatRelayer(address)`.
    pub async fn set_heartbeat_relayer(
        &self,
        from: EvmAddress,
        relayer: EvmAddress,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_SET_HEARTBEAT_RELAYER);
        data.extend_from_slice(&encode_address(relayer));
        self.eth_send_transaction(from, Some(self.addresses.safety_plane), &data)
            .await
    }

    /// Registra um heartbeat Juno x/clock v2 em `SafetyPlane.recordHeartbeat(uint64,uint64,bytes32)`.
    pub async fn record_heartbeat(
        &self,
        from: EvmAddress,
        juno_height: u64,
        juno_timestamp: u64,
        proof_hash: [u8; 32],
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 96);
        data.extend_from_slice(&SEL_RECORD_HEARTBEAT);
        data.extend_from_slice(&encode_u64(juno_height));
        data.extend_from_slice(&encode_u64(juno_timestamp));
        data.extend_from_slice(&proof_hash);
        self.eth_send_transaction(from, Some(self.addresses.safety_plane), &data)
            .await
    }

    /// Consulta frescor de heartbeat em `SafetyPlane.isHeartbeatFresh() -> bool`.
    pub async fn is_heartbeat_fresh(&self) -> Result<bool, OnchainClientError> {
        let raw = self
            .eth_call(self.addresses.safety_plane, &SEL_IS_HEARTBEAT_FRESH)
            .await?;
        decode_bool(&raw)
    }

    // -------------------------------------------------------------------------
    // WavsSgxTeeVerifier
    // -------------------------------------------------------------------------

    /// Fixa uma medição de enclave em `WavsSgxTeeVerifier.setPinnedMeasurement(bytes32,bool)`.
    pub async fn set_pinned_tee_measurement(
        &self,
        from: EvmAddress,
        measurement: [u8; 32],
        allowed: bool,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&SEL_SET_PINNED_MEASUREMENT);
        data.extend_from_slice(&measurement);
        data.extend_from_slice(&encode_bool(allowed));
        self.eth_send_transaction(from, Some(self.addresses.wavs_sgx_tee_verifier), &data)
            .await
    }

    /// Consulta se uma medição está fixada em `WavsSgxTeeVerifier.pinnedMeasurements(bytes32)`.
    pub async fn is_tee_measurement_pinned(
        &self,
        measurement: [u8; 32],
    ) -> Result<bool, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_PINNED_MEASUREMENTS);
        data.extend_from_slice(&measurement);
        let raw = self
            .eth_call(self.addresses.wavs_sgx_tee_verifier, &data)
            .await?;
        decode_bool(&raw)
    }

    /// Consulta `WavsSgxTeeVerifier.maxAttestationAgeSecs()`.
    pub async fn tee_max_attestation_age_secs(&self) -> Result<u64, OnchainClientError> {
        let raw = self
            .eth_call(
                self.addresses.wavs_sgx_tee_verifier,
                &SEL_MAX_ATTESTATION_AGE,
            )
            .await?;
        decode_u64(&raw)
    }

    // -------------------------------------------------------------------------
    // ProofSchemeRouter
    // -------------------------------------------------------------------------

    /// Configura a política de ciclo de vida em `ProofSchemeRouter.setSchemePolicy(...)`.
    pub async fn set_scheme_policy(
        &self,
        from: EvmAddress,
        scheme_id: [u8; 32],
        status: ProofSchemeStatus,
        sunset_timestamp: u64,
        requires_tee_co_attestation: bool,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 128);
        data.extend_from_slice(&SEL_SET_SCHEME_POLICY);
        data.extend_from_slice(&scheme_id);
        data.extend_from_slice(&encode_u64(status as u64));
        data.extend_from_slice(&encode_u64(sunset_timestamp));
        data.extend_from_slice(&encode_bool(requires_tee_co_attestation));
        self.eth_send_transaction(from, Some(self.addresses.proof_scheme_router), &data)
            .await
    }

    /// Avalia a política em `ProofSchemeRouter.evaluateSchemePolicy(bytes32) -> (bool, bytes32)`.
    pub async fn evaluate_scheme_policy(
        &self,
        scheme_id: [u8; 32],
    ) -> Result<(bool, [u8; 32]), OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_EVALUATE_SCHEME_POLICY);
        data.extend_from_slice(&scheme_id);
        let raw = self
            .eth_call(self.addresses.proof_scheme_router, &data)
            .await?;
        decode_bool_bytes32(&raw)
    }

    // -------------------------------------------------------------------------
    // ActionGate
    // -------------------------------------------------------------------------

    /// Lê `ActionGate.lastNonce(bytes32)`.
    pub async fn action_gate_last_nonce(
        &self,
        agent_id: [u8; 32],
    ) -> Result<u64, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_LAST_NONCE);
        data.extend_from_slice(&agent_id);
        let raw = self.eth_call(self.addresses.action_gate, &data).await?;
        decode_u64(&raw)
    }

    /// Lê o endereço de `SafetyPlane` vinculado em `ActionGate.safetyPlane()`.
    pub async fn action_gate_safety_plane(&self) -> Result<EvmAddress, OnchainClientError> {
        let raw = self
            .eth_call(self.addresses.action_gate, &SEL_SAFETY_PLANE)
            .await?;
        decode_address(&raw)
    }

    /// Lê o endereço de `AegisPolicyRegistry` vinculado em `ActionGate.policyRegistry()`.
    pub async fn action_gate_policy_registry(&self) -> Result<EvmAddress, OnchainClientError> {
        let raw = self
            .eth_call(self.addresses.action_gate, &SEL_POLICY_REGISTRY)
            .await?;
        decode_address(&raw)
    }

    /// Vincula `AegisPolicyRegistry` ao `ActionGate.setPolicyRegistry(address)`.
    pub async fn set_action_gate_policy_registry(
        &self,
        from: EvmAddress,
        registry: EvmAddress,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_SET_POLICY_REGISTRY);
        data.extend_from_slice(&encode_address(registry));
        self.eth_send_transaction(from, Some(self.addresses.action_gate), &data)
            .await
    }

    /// Vincula `ProofSchemeRouter` ao `ActionGate.setProofSchemeRouter(address)`.
    pub async fn set_action_gate_proof_scheme_router(
        &self,
        from: EvmAddress,
        router: EvmAddress,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_SET_PROOF_SCHEME_ROUTER);
        data.extend_from_slice(&encode_address(router));
        self.eth_send_transaction(from, Some(self.addresses.action_gate), &data)
            .await
    }

    /// Lê o endereço de `ProofSchemeRouter` vinculado em `ActionGate.proofSchemeRouter()`.
    pub async fn action_gate_proof_scheme_router(&self) -> Result<EvmAddress, OnchainClientError> {
        let raw = self
            .eth_call(self.addresses.action_gate, &SEL_PROOF_SCHEME_ROUTER)
            .await?;
        decode_address(&raw)
    }

    /// Vincula `WavsSgxTeeVerifier` ao `ActionGate.setTeeAttestationVerifier(address)`.
    pub async fn set_action_gate_tee_verifier(
        &self,
        from: EvmAddress,
        verifier: EvmAddress,
    ) -> Result<EvmTxReceipt, OnchainClientError> {
        let mut data = Vec::with_capacity(4 + 32);
        data.extend_from_slice(&SEL_SET_TEE_ATTESTATION_VERIFIER);
        data.extend_from_slice(&encode_address(verifier));
        self.eth_send_transaction(from, Some(self.addresses.action_gate), &data)
            .await
    }

    /// Lê o endereço de `WavsSgxTeeVerifier` vinculado em `ActionGate.teeAttestationVerifier()`.
    pub async fn action_gate_tee_verifier(&self) -> Result<EvmAddress, OnchainClientError> {
        let raw = self
            .eth_call(self.addresses.action_gate, &SEL_TEE_ATTESTATION_VERIFIER)
            .await?;
        decode_address(&raw)
    }
}

// =============================================================================
// Cliente de Ancoragem MMR Solana (`arkhe-verify`)
// =============================================================================

/// Cliente para validação e construção de ancoragem de raízes MMR no programa Anchor
/// `arkhe-verify` (`arkhe-solana/programs/arkhe-verify/src/lib.rs:L51-L80`).
#[derive(Debug, Clone)]
pub struct SolanaMmrAnchorClient {
    program_id: String,
    rpc_url: Option<String>,
    http: reqwest::Client,
}

impl Default for SolanaMmrAnchorClient {
    fn default() -> Self {
        Self::new(ARKHE_VERIFY_PROGRAM_ID, None)
            .expect("SolanaMmrAnchorClient padrão sem rpc_url deve inicializar")
    }
}

impl SolanaMmrAnchorClient {
    /// Cria um cliente de ancoragem MMR para `arkhe-verify`.
    pub fn new(
        program_id: impl Into<String>,
        rpc_url: Option<String>,
    ) -> Result<Self, OnchainClientError> {
        let validated_url = match rpc_url {
            Some(url) => Some(validate_rpc_url(&url)?),
            None => None,
        };
        let http = build_rpc_http_client()?;
        Ok(Self {
            program_id: program_id.into(),
            rpc_url: validated_url,
            http,
        })
    }

    /// Calcula o discriminador Anchor de 8 bytes `sha256("global:update_mmr_root")[..8]`.
    pub fn update_mmr_root_discriminator() -> [u8; 8] {
        let digest = Sha256::digest(b"global:update_mmr_root");
        let mut disc = [0u8; 8];
        disc.copy_from_slice(&digest[..8]);
        disc
    }

    /// Calcula uma raiz determinística de recibos para ancoragem no checkpoint MMR.
    pub fn compute_receipt_mmr_root(
        receipt_digests: &[[u8; 32]],
    ) -> Result<[u8; 32], MmrAnchorError> {
        if receipt_digests.is_empty() {
            return Err(MmrAnchorError::InvalidLeafCount);
        }
        let mut level: Vec<[u8; 32]> = receipt_digests.to_vec();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for chunk in level.chunks(2) {
                let mut hasher = Sha256::new();
                hasher.update(b"ARKHE-MMR-NODE-V1");
                hasher.update(chunk[0]);
                hasher.update(chunk.get(1).copied().unwrap_or(chunk[0]));
                let digest = hasher.finalize();
                let mut node = [0u8; 32];
                node.copy_from_slice(&digest);
                next.push(node);
            }
            level = next;
        }
        let root = level[0];
        if root == [0u8; 32] {
            return Err(MmrAnchorError::InvalidMmrRoot);
        }
        Ok(root)
    }

    /// Valida regras de entrada e autoridade em paridade estrita com
    /// `arkhe-solana/programs/arkhe-verify/src/lib.rs::validate_mmr_root_update`.
    pub fn validate_mmr_root_update(
        existing_authority: [u8; 32],
        existing_leaf_count: u64,
        signer: [u8; 32],
        root: [u8; 32],
        leaf_count: u64,
    ) -> Result<(), MmrAnchorError> {
        if root == [0u8; 32] {
            return Err(MmrAnchorError::InvalidMmrRoot);
        }
        if leaf_count == 0 {
            return Err(MmrAnchorError::InvalidLeafCount);
        }
        if existing_authority == [0u8; 32] || existing_authority != signer {
            return Err(MmrAnchorError::UnauthorizedRootAuthority);
        }
        if leaf_count < existing_leaf_count {
            return Err(MmrAnchorError::NonMonotonicLeafCount {
                existing: existing_leaf_count,
                proposed: leaf_count,
            });
        }
        Ok(())
    }

    /// Constrói e valida a instrução Anchor `update_mmr_root(root, leaf_count)` em modo fail-closed.
    pub fn build_update_mmr_root_instruction(
        &self,
        existing_authority: [u8; 32],
        existing_leaf_count: u64,
        signer: [u8; 32],
        root: [u8; 32],
        leaf_count: u64,
    ) -> Result<SolanaMmrAnchorInstruction, MmrAnchorError> {
        Self::validate_mmr_root_update(
            existing_authority,
            existing_leaf_count,
            signer,
            root,
            leaf_count,
        )?;
        let mut data = Vec::with_capacity(8 + 32 + 8);
        data.extend_from_slice(&Self::update_mmr_root_discriminator());
        data.extend_from_slice(&root);
        data.extend_from_slice(&leaf_count.to_le_bytes());

        Ok(SolanaMmrAnchorInstruction {
            program_id: self.program_id.clone(),
            mmr_root_seed: MMR_ROOT_SEED.to_vec(),
            authority: signer,
            root,
            leaf_count,
            data,
        })
    }

    /// Envia uma transação Solana assinada (base64) via JSON-RPC `sendTransaction`.
    pub async fn send_signed_transaction(
        &self,
        signed_tx_base64: &str,
    ) -> Result<String, OnchainClientError> {
        let rpc_url = self.rpc_url.as_deref().ok_or_else(|| {
            OnchainClientError::Transport("URL RPC Solana não configurada".into())
        })?;
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method: "sendTransaction",
            params: serde_json::json!([
                signed_tx_base64,
                { "encoding": "base64", "preflightCommitment": "confirmed" }
            ]),
        };
        let http_req = self.http.post(rpc_url).json(&req);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            http_req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| OnchainClientError::Transport(e.to_string()))?;
        let body = read_rpc_body_bounded(resp, MAX_RPC_RESPONSE_BYTES).await?;
        let parsed: JsonRpcResponse = serde_json::from_slice(&body)
            .map_err(|e| OnchainClientError::InvalidResponse(e.to_string()))?;
        if let Some(err) = parsed.error {
            return Err(OnchainClientError::RpcError {
                code: err.code,
                message: err.message,
            });
        }
        parsed
            .result
            .and_then(|v| v.as_str().map(ToString::to_string))
            .ok_or_else(|| {
                OnchainClientError::InvalidResponse("assinatura ausente em sendTransaction".into())
            })
    }
}

// =============================================================================
// Auxiliares de codificação/decodificação ABI (32 bytes big-endian)
// =============================================================================

/// Codifica um `address` EVM como palavra ABI de 32 bytes.
pub fn encode_address(addr: EvmAddress) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(&addr.0);
    word
}

/// Codifica um `uint64` como palavra ABI de 32 bytes.
pub fn encode_u64(val: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&val.to_be_bytes());
    word
}

/// Codifica um `bool` como palavra ABI de 32 bytes.
pub fn encode_bool(val: bool) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[31] = u8::from(val);
    word
}

fn decode_bool(raw: &[u8]) -> Result<bool, OnchainClientError> {
    if raw.len() < 32 {
        return Err(OnchainClientError::AbiDecode(format!(
            "esperado >= 32 bytes para bool, recebido {}",
            raw.len()
        )));
    }
    Ok(raw[31] != 0)
}

fn decode_u64(raw: &[u8]) -> Result<u64, OnchainClientError> {
    if raw.len() < 32 {
        return Err(OnchainClientError::AbiDecode(format!(
            "esperado >= 32 bytes para uint64, recebido {}",
            raw.len()
        )));
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&raw[24..32]);
    Ok(u64::from_be_bytes(buf))
}

fn decode_address(raw: &[u8]) -> Result<EvmAddress, OnchainClientError> {
    if raw.len() < 32 {
        return Err(OnchainClientError::AbiDecode(format!(
            "esperado >= 32 bytes para address, recebido {}",
            raw.len()
        )));
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&raw[12..32]);
    Ok(EvmAddress(addr))
}

fn decode_bool_bytes32(raw: &[u8]) -> Result<(bool, [u8; 32]), OnchainClientError> {
    if raw.len() < 64 {
        return Err(OnchainClientError::AbiDecode(format!(
            "esperado >= 64 bytes para (bool, bytes32), recebido {}",
            raw.len()
        )));
    }
    let ok = raw[31] != 0;
    let mut code = [0u8; 32];
    code.copy_from_slice(&raw[32..64]);
    Ok((ok, code))
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, OnchainClientError> {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(stripped).map_err(|e| OnchainClientError::InvalidHex(e.to_string()))
}

fn parse_hex_u64(raw: &str) -> Result<u64, OnchainClientError> {
    let stripped = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    u64::from_str_radix(stripped, 16).map_err(|e| OnchainClientError::InvalidHex(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solana_mmr_validation_matches_arkhe_verify_rules() {
        let client = SolanaMmrAnchorClient::default();
        let authority = [0x11u8; 32];
        let other = [0x22u8; 32];
        let root = [0xABu8; 32];

        // Raiz zerada falha fechado.
        assert_eq!(
            SolanaMmrAnchorClient::validate_mmr_root_update(authority, 1, authority, [0u8; 32], 2),
            Err(MmrAnchorError::InvalidMmrRoot)
        );
        // leaf_count == 0 falha fechado.
        assert_eq!(
            SolanaMmrAnchorClient::validate_mmr_root_update(authority, 0, authority, root, 0),
            Err(MmrAnchorError::InvalidLeafCount)
        );
        // Autoridade divergente ou zerada falha fechado.
        assert_eq!(
            SolanaMmrAnchorClient::validate_mmr_root_update(authority, 1, other, root, 2),
            Err(MmrAnchorError::UnauthorizedRootAuthority)
        );
        assert_eq!(
            SolanaMmrAnchorClient::validate_mmr_root_update([0u8; 32], 1, [0u8; 32], root, 2),
            Err(MmrAnchorError::UnauthorizedRootAuthority)
        );
        // Contagem regressiva falha fechado.
        assert_eq!(
            SolanaMmrAnchorClient::validate_mmr_root_update(authority, 10, authority, root, 9),
            Err(MmrAnchorError::NonMonotonicLeafCount {
                existing: 10,
                proposed: 9
            })
        );

        // Atualização válida produz payload Anchor de 48 bytes.
        let ix = client
            .build_update_mmr_root_instruction(authority, 10, authority, root, 12)
            .expect("instrução válida");
        assert_eq!(ix.program_id, ARKHE_VERIFY_PROGRAM_ID);
        assert_eq!(ix.mmr_root_seed, b"mmr_root");
        assert_eq!(ix.data.len(), 48);
        assert_eq!(
            &ix.data[..8],
            &SolanaMmrAnchorClient::update_mmr_root_discriminator()
        );
        assert_eq!(&ix.data[8..40], &root);
        assert_eq!(&ix.data[40..48], &12u64.to_le_bytes());
    }

    #[tokio::test]
    async fn onchain_rpc_client_rejects_private_metadata_and_dns_rebinding() {
        let addresses = AgievmContractAddresses {
            action_gate: EvmAddress([0x01; 20]),
            safety_plane: EvmAddress([0x02; 20]),
            aegis_policy_registry: EvmAddress([0x03; 20]),
            wavs_sgx_tee_verifier: EvmAddress([0x04; 20]),
            proof_scheme_router: EvmAddress([0x05; 20]),
        };

        for bad_url in [
            "",
            "http://rpc.example.com",
            "https://user:pass@rpc.example.com",
            "https://10.0.0.1",
            "https://100.64.0.1",
            "https://[fc00::1]",
            "https://[fd00:ec2::254]",
            "https://169.254.169.254",
            "https://[fe80::1]:8545",
            "https://metadata.google.internal",
        ] {
            assert!(
                matches!(
                    AgievmOnchainClient::new(bad_url, addresses),
                    Err(OnchainClientError::InvalidEndpointUrl(_))
                ),
                "AgievmOnchainClient::new deve rejeitar URL SSRF/insegura: {bad_url}"
            );
            assert!(
                matches!(
                    SolanaMmrAnchorClient::new(ARKHE_VERIFY_PROGRAM_ID, Some(bad_url.to_string())),
                    Err(OnchainClientError::InvalidEndpointUrl(_))
                ),
                "SolanaMmrAnchorClient::new deve rejeitar URL SSRF/insegura: {bad_url}"
            );
        }

        // Loopback local (Anvil) e HTTPS público permanecem válidos.
        assert!(AgievmOnchainClient::new("http://127.0.0.1:8545", addresses).is_ok());
        assert!(AgievmOnchainClient::new("https://rpc.example.com", addresses).is_ok());

        // SafeEgressResolver configurado no cliente HTTP falha fechado em DNS rebinding / metadata.
        let client = build_rpc_http_client().expect("cliente HTTP RPC endurecido");
        let started = std::time::Instant::now();
        assert!(
            client
                .get("http://metadata.google.internal/")
                .send()
                .await
                .is_err(),
            "build_rpc_http_client deve bloquear metadata.google.internal via SafeEgressResolver"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "SafeEgressResolver deve rejeitar metadata imediatamente sem I/O"
        );
        let resolver = arkhe_core::egress::SafeEgressResolver::new(true);
        for private_addr in [
            "10.0.0.1:443",
            "100.64.0.1:443",
            "[fc00::1]:443",
            "[fd00:ec2::254]:80",
        ] {
            assert!(
                resolver
                    .validate_addrs(vec![private_addr.parse().unwrap()])
                    .is_err(),
                "SafeEgressResolver deve rejeitar {private_addr}"
            );
        }
    }

    #[tokio::test]
    async fn agievm_and_solana_rpc_propagate_w3c_traceparent() {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tracing::Instrument;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-onchain-client-test", "info").await;
            })
            .await;

        async fn read_http_headers(stream: &mut tokio::net::TcpStream) -> HashMap<String, String> {
            let mut raw = Vec::new();
            let mut chunk = [0u8; 1024];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            let text = String::from_utf8_lossy(&raw);
            let head = text.split("\r\n\r\n").next().unwrap_or("");
            let mut headers = HashMap::new();
            for line in head.lines().skip(1) {
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                }
            }
            headers
        }

        fn assert_w3c_traceparent(
            headers: &HashMap<String, String>,
            expected_trace_id: &str,
            expected_tracestate: &str,
            label: &str,
        ) {
            let tp = headers
                .get("traceparent")
                .unwrap_or_else(|| panic!("{label}: cabeçalho traceparent ausente: {headers:?}"));
            let parts: Vec<&str> = tp.split('-').collect();
            assert_eq!(
                parts.len(),
                4,
                "{label}: traceparent deve seguir 00-<trace_id>-<span_id>-01, obtido: {tp}"
            );
            assert_eq!(parts[0], "00", "{label}: versão W3C inválida em {tp}");
            assert_eq!(
                parts[1], expected_trace_id,
                "{label}: trace_id divergente em {tp}"
            );
            assert_eq!(
                parts[2].len(),
                16,
                "{label}: span_id deve ter 16 hex em {tp}"
            );
            assert!(
                parts[2].chars().all(|c| c.is_ascii_hexdigit()) && parts[2] != "0000000000000000",
                "{label}: span_id inválido em {tp}"
            );
            assert_eq!(parts[3], "01", "{label}: trace-flags esperado 01 em {tp}");
            assert_eq!(
                headers.get("tracestate").map(String::as_str),
                Some(expected_tracestate),
                "{label}: tracestate divergente"
            );
        }

        let agievm_captured: Arc<Mutex<Option<HashMap<String, String>>>> =
            Arc::new(Mutex::new(None));
        let agievm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let agievm_addr = agievm_listener.local_addr().unwrap();
        let agievm_cap_srv = Arc::clone(&agievm_captured);
        let agievm_srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = agievm_listener.accept().await {
                let headers = read_http_headers(&mut stream).await;
                *agievm_cap_srv.lock().unwrap() = Some(headers);
                let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x7a69"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let solana_captured: Arc<Mutex<Option<HashMap<String, String>>>> =
            Arc::new(Mutex::new(None));
        let solana_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let solana_addr = solana_listener.local_addr().unwrap();
        let solana_cap_srv = Arc::clone(&solana_captured);
        let solana_srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = solana_listener.accept().await {
                let headers = read_http_headers(&mut stream).await;
                *solana_cap_srv.lock().unwrap() = Some(headers);
                let body = r#"{"jsonrpc":"2.0","id":1,"result":"5MockSig1111111111111111111111"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let expected_tracestate = "arkhe=onchain-client-rpc";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("onchain_client.w3c_rpc");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let addresses = AgievmContractAddresses {
            action_gate: EvmAddress([0x01; 20]),
            safety_plane: EvmAddress([0x02; 20]),
            aegis_policy_registry: EvmAddress([0x03; 20]),
            wavs_sgx_tee_verifier: EvmAddress([0x04; 20]),
            proof_scheme_router: EvmAddress([0x05; 20]),
        };
        let agievm = AgievmOnchainClient::new(format!("http://{agievm_addr}"), addresses)
            .expect("cliente AGIEVM loopback válido");
        let solana = SolanaMmrAnchorClient::new(
            ARKHE_VERIFY_PROGRAM_ID,
            Some(format!("http://{solana_addr}")),
        )
        .expect("cliente Solana loopback válido");

        async {
            let chain_id = agievm
                .eth_chain_id()
                .await
                .expect("eth_chainId deve suceder");
            assert_eq!(chain_id, 31337);
            let sig = solana
                .send_signed_transaction("AAAA")
                .await
                .expect("send_signed_transaction deve suceder");
            assert_eq!(sig, "5MockSig1111111111111111111111");
        }
        .instrument(span)
        .await;

        let _ = agievm_srv.await;
        let _ = solana_srv.await;

        let agievm_headers = agievm_captured
            .lock()
            .unwrap()
            .clone()
            .expect("requisição AGIEVM não recebida");
        assert_w3c_traceparent(
            &agievm_headers,
            expected_trace_id,
            expected_tracestate,
            "AgievmOnchainClient::rpc_call",
        );

        let solana_headers = solana_captured
            .lock()
            .unwrap()
            .clone()
            .expect("requisição Solana não recebida");
        assert_w3c_traceparent(
            &solana_headers,
            expected_trace_id,
            expected_tracestate,
            "SolanaMmrAnchorClient::send_signed_transaction",
        );
    }
}
