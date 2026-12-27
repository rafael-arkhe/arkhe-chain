//! Cliente único de governança EVM (`contracts/agievm/src/`) e relayer assíncrono de
//! checkpoints MMR para Solana (`arkhe-solana/programs/arkhe-verify/src/lib.rs`).
//!
//! Este módulo consolida o acesso do `arkhe-runtime` ao hub EVM autoritativo:
//! - Consultas e transações JSON-RPC tipadas para `AegisPolicyRegistry`, `SafetyPlane`,
//!   `ModelRegistry`, `ActionGate`, `WavsSgxTeeVerifier` e `WormGraphReceiptAnchor`;
//! - Relayer assíncrono que lê `(mmrRoot, sequence)` do hub EVM e ancora checkpoints
//!   monotônicos via instrução `post_mmr_root(root: [u8; 32], leaf_count: u64)` no programa
//!   Solana `arkhe-verify`.

use async_trait::async_trait;
use reqwest::{redirect::Policy, Client};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use thiserror::Error;

/// Timeout padrão de conexão HTTP para os clientes JSON-RPC EVM e Solana.
pub const DEFAULT_EVM_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão de requisição HTTP para os clientes JSON-RPC EVM e Solana.
pub const DEFAULT_EVM_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Limite máximo (2 MiB) para o corpo de respostas JSON-RPC dos clientes EVM e Solana.
pub const MAX_GOVERNANCE_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

async fn read_rpc_json_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Value, EvmHubError> {
    if let Some(content_length) = resp.content_length() {
        if content_length > max_bytes as u64 {
            return Err(EvmHubError::InvalidResponse(format!(
                "corpo da resposta JSON-RPC excede o limite de {max_bytes} bytes (Content-Length: {content_length})"
            )));
        }
    }

    let initial_capacity = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_bytes));
    let mut body = Vec::with_capacity(initial_capacity);

    while let Some(chunk) = resp.chunk().await? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(EvmHubError::InvalidResponse(format!(
                "corpo da resposta JSON-RPC excede o limite de {max_bytes} bytes durante leitura por chunks"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&body).map_err(|e| {
        EvmHubError::InvalidResponse(format!("falha ao desserializar resposta JSON-RPC: {e}"))
    })
}

fn build_hardened_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Client, EvmHubError> {
    if connect_timeout.is_zero() {
        return Err(EvmHubError::InvalidInput(
            "connect_timeout HTTP deve ser maior que zero".into(),
        ));
    }
    if request_timeout.is_zero() {
        return Err(EvmHubError::InvalidInput(
            "request_timeout HTTP deve ser maior que zero".into(),
        ));
    }
    Client::builder()
        .redirect(Policy::custom(|attempt| {
            attempt.error("redirecionamento HTTP bloqueado (fail-closed)")
        }))
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .build()
        .map_err(EvmHubError::Transport)
}

/// Identificador canônico do programa Solana `arkhe-verify` (`arkhe-solana/programs/arkhe-verify/src/lib.rs`).
pub const ARKHE_VERIFY_PROGRAM_ID: &str = "85bCURXZaXqGuFG6iwAUVnjexm5FwNZwUj9odzUAJwaY";

/// Semente PDA canônica da conta `MmrRootAccount` em `arkhe-verify`.
pub const MMR_ROOT_PDA_SEED: &[u8] = b"mmr_root";

// Seletores ABI canônicos (4 bytes) dos contratos do hub EVM em `contracts/agievm/src/`.
const SEL_VERIFY_SKILL: &str = "373d8e40"; // verifySkill(bytes32,bytes32)
const SEL_PIN_SKILL: &str = "2c27b08f"; // pinSkill(bytes32,bytes32)
const SEL_REVOKE_SKILL: &str = "615ef428"; // revokeSkill(bytes32)
const SEL_CIRCUIT_BREAKER_TRIPPED: &str = "18531d77"; // circuitBreakerTripped()
const SEL_IS_HEARTBEAT_FRESH: &str = "c624877e"; // isHeartbeatFresh()
const SEL_RESOLVE_MODEL: &str = "5c23bdf5"; // resolve(bytes32)
const SEL_ACTIVE_MODEL_ID: &str = "43324640"; // activeModelId()
const SEL_MMR_ROOT: &str = "d21ddc61"; // mmrRoot()
const SEL_SEQUENCE: &str = "529d15cc"; // sequence()
const SEL_ANCHOR_RECEIPT: &str = "4ae4fbae"; // anchorReceipt(bytes32,bytes32,bytes32)

/// Seletor ABI canônico (4 bytes) de `AegisPolicyRegistry.reportFleetOodShift(bytes32,bytes32,bytes32,uint64)`.
pub const SEL_REPORT_FLEET_OOD_SHIFT: &str = "07c68038";
/// Seletor ABI canônico (4 bytes) de `AegisPolicyRegistry.getPolicyStage(bytes32)`.
pub const SEL_GET_POLICY_STAGE: &str = "e7eccb20";

/// Erros retornados pelo cliente EVM ou pelo relayer Solana MMR.
#[derive(Debug, Error)]
pub enum EvmHubError {
    #[error("falha de transporte HTTP/JSON-RPC: {0}")]
    Transport(#[from] reqwest::Error),

    #[error("erro JSON-RPC ({code}): {message}")]
    Rpc { code: i64, message: String },

    #[error("resposta JSON-RPC inválida ou malformada: {0}")]
    InvalidResponse(String),

    #[error("parâmetro inválido: {0}")]
    InvalidInput(String),

    #[error("checkpoint MMR rejeitado pelos invariantes fail-closed: {0}")]
    InvalidCheckpoint(String),
}

/// Endereços implantados dos contratos do hub de governança EVM (`contracts/agievm/src/`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvmHubAddresses {
    pub action_gate: String,
    pub safety_plane: String,
    pub aegis_policy_registry: String,
    pub model_registry: String,
    pub wavs_sgx_tee_verifier: String,
    pub receipt_anchor: String,
}

/// Resultado tipado de `AegisPolicyRegistry.verifySkill(bytes32,bytes32)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillVerificationResult {
    pub valid: bool,
    pub reason_code: [u8; 32],
}

/// Relatório tipado de desvio OOD de uma instância da frota L10 destinado ao gancho
/// `IFleetOodDemotionHook::reportFleetOodShift(bytes32,bytes32,bytes32,uint64)` em
/// `AegisPolicyRegistry.sol`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetOodShiftReport {
    pub policy_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub ood_evidence_digest: [u8; 32],
    pub epoch: u64,
}

impl FleetOodShiftReport {
    /// Valida em modo fail-closed que `policy_id`, `instance_id` e `ood_evidence_digest`
    /// não são nulos (`[0u8; 32]`).
    pub fn validate(&self) -> Result<(), EvmHubError> {
        if self.policy_id == [0u8; 32] {
            return Err(EvmHubError::InvalidInput(
                "policy_id não pode ser zero ([0u8; 32])".into(),
            ));
        }
        if self.instance_id == [0u8; 32] {
            return Err(EvmHubError::InvalidInput(
                "instance_id não pode ser zero ([0u8; 32])".into(),
            ));
        }
        if self.ood_evidence_digest == [0u8; 32] {
            return Err(EvmHubError::InvalidInput(
                "ood_evidence_digest não pode ser zero ([0u8; 32])".into(),
            ));
        }
        Ok(())
    }
}

/// Interface assíncrona fail-closed para reportar desvios OOD da frota L10 ao gancho
/// `IFleetOodDemotionHook` em `AegisPolicyRegistry.sol` e consultar o estágio gradual da política.
#[async_trait]
pub trait FleetOodDemotionReporter: Send + Sync {
    /// Submete `reportFleetOodShift(policyId, instanceId, oodEvidenceDigest, epoch)` on-chain
    /// e retorna o hash da transação confirmada (`0x...`).
    async fn report_fleet_ood_shift(
        &self,
        policy_id: [u8; 32],
        instance_id: [u8; 32],
        ood_evidence_digest: [u8; 32],
        epoch: u64,
    ) -> Result<String, EvmHubError>;

    /// Consulta o estágio gradual atual da política (`getPolicyStage(policyId)` -> `uint8`).
    async fn get_policy_stage(&self, policy_id: [u8; 32]) -> Result<u8, EvmHubError>;
}

/// Checkpoint MMR lido do contrato `WormGraphReceiptAnchor.sol` no hub EVM.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct MmrCheckpoint {
    pub root: [u8; 32],
    pub leaf_count: u64,
    pub evm_chain_id: u64,
    pub evm_block_number: u64,
}

/// Payload canônico da instrução Anchor `post_mmr_root(root, leaf_count)` em `arkhe-verify`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SolanaPostMmrRootInstruction {
    pub program_id: String,
    pub pda_seed: String,
    pub authority: String,
    pub root_hex: String,
    pub leaf_count: u64,
    pub instruction_data_hex: String,
}

/// Recibo retornado após o envio assíncrono de `post_mmr_root` ao endpoint Solana RPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SolanaRelayReceipt {
    pub signature: String,
    pub root: [u8; 32],
    pub leaf_count: u64,
    pub instruction: SolanaPostMmrRootInstruction,
}

/// Cliente JSON-RPC único conectado aos contratos do hub de governança EVM (`contracts/agievm/src/`).
#[derive(Debug, Clone)]
pub struct EvmGovernanceHubClient {
    rpc_url: String,
    addresses: EvmHubAddresses,
    http: Client,
    ood_reporter_sender: Option<String>,
}

impl EvmGovernanceHubClient {
    /// Cria uma nova instância do cliente único apontando para `rpc_url` e os endereços do hub EVM,
    /// com cliente HTTP endurecido (`Policy::none()` e timeouts explícitos).
    pub fn new(
        rpc_url: impl Into<String>,
        addresses: EvmHubAddresses,
    ) -> Result<Self, EvmHubError> {
        Self::new_with_timeouts(
            rpc_url,
            addresses,
            DEFAULT_EVM_HTTP_CONNECT_TIMEOUT,
            DEFAULT_EVM_HTTP_REQUEST_TIMEOUT,
        )
    }

    /// Cria uma nova instância do cliente único com timeouts HTTP explícitos e sem redirecionamentos.
    pub fn new_with_timeouts(
        rpc_url: impl Into<String>,
        addresses: EvmHubAddresses,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, EvmHubError> {
        let http = build_hardened_http_client(connect_timeout, request_timeout)?;
        Ok(Self {
            rpc_url: rpc_url.into(),
            addresses,
            http,
            ood_reporter_sender: None,
        })
    }

    /// Configura o remetente autorizado (`relayer` ou `authorizedIssuer`) utilizado ao invocar
    /// `AegisPolicyRegistry.reportFleetOodShift` via trait [`FleetOodDemotionReporter`].
    #[must_use]
    pub fn with_ood_reporter_sender(mut self, sender: impl Into<String>) -> Self {
        self.ood_reporter_sender = Some(sender.into());
        self
    }

    /// Retorna os endereços configurados do hub EVM.
    pub fn addresses(&self) -> &EvmHubAddresses {
        &self.addresses
    }

    /// Executa uma chamada JSON-RPC genérica no nó EVM.
    pub async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, EvmHubError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let req = self.http.post(&self.rpc_url).json(&payload);
        let http_resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await?
        .error_for_status()?;
        let resp = read_rpc_json_bounded(http_resp, MAX_GOVERNANCE_RPC_RESPONSE_BYTES).await?;

        if let Some(err) = resp.get("error") {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("erro JSON-RPC desconhecido")
                .to_string();
            return Err(EvmHubError::Rpc { code, message });
        }

        resp.get("result")
            .cloned()
            .ok_or_else(|| EvmHubError::InvalidResponse("campo 'result' ausente".to_string()))
    }

    /// Consulta o `chainId` EIP-155 do hub EVM (`eth_chainId`).
    pub async fn chain_id(&self) -> Result<u64, EvmHubError> {
        let res = self.rpc_call("eth_chainId", json!([])).await?;
        parse_hex_u64(
            res.as_str()
                .ok_or_else(|| EvmHubError::InvalidResponse("eth_chainId não é string".into()))?,
        )
    }

    /// Consulta o número do bloco mais recente (`eth_blockNumber`).
    pub async fn block_number(&self) -> Result<u64, EvmHubError> {
        let res = self.rpc_call("eth_blockNumber", json!([])).await?;
        parse_hex_u64(
            res.as_str().ok_or_else(|| {
                EvmHubError::InvalidResponse("eth_blockNumber não é string".into())
            })?,
        )
    }

    /// Executa `eth_call` somente leitura contra `to` com `calldata_hex` (`0x...`).
    pub async fn eth_call(&self, to: &str, calldata_hex: &str) -> Result<Vec<u8>, EvmHubError> {
        let res = self
            .rpc_call(
                "eth_call",
                json!([{ "to": to, "data": calldata_hex }, "latest"]),
            )
            .await?;
        let hex_str = res
            .as_str()
            .ok_or_else(|| EvmHubError::InvalidResponse("eth_call não retornou string".into()))?;
        decode_hex_bytes(hex_str)
    }

    /// Envia uma transação (`eth_sendTransaction`) em ambiente dev/Anvil e aguarda confirmação.
    pub async fn send_transaction_and_wait(
        &self,
        from: &str,
        to: Option<&str>,
        data_hex: &str,
    ) -> Result<Value, EvmHubError> {
        let mut tx = json!({
            "from": from,
            "data": data_hex,
            "gas": "0x7a1200",
        });
        if let Some(target) = to {
            tx["to"] = Value::String(target.to_string());
        }
        let tx_hash_val = self.rpc_call("eth_sendTransaction", json!([tx])).await?;
        let tx_hash = tx_hash_val
            .as_str()
            .ok_or_else(|| EvmHubError::InvalidResponse("tx hash inválido".into()))?;

        for _ in 0..50 {
            let receipt = self
                .rpc_call("eth_getTransactionReceipt", json!([tx_hash]))
                .await?;
            if !receipt.is_null() {
                let status = receipt
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("0x0");
                if status != "0x1" {
                    return Err(EvmHubError::InvalidResponse(format!(
                        "transação {tx_hash} revertida (status={status})"
                    )));
                }
                return Ok(receipt);
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        Err(EvmHubError::InvalidResponse(format!(
            "timeout aguardando recibo da transação {tx_hash}"
        )))
    }

    /// Verifica em `AegisPolicyRegistry` se `(skill_id, skill_hash)` está fixado e ativo.
    pub async fn verify_skill(
        &self,
        skill_id: [u8; 32],
        skill_hash: [u8; 32],
    ) -> Result<SkillVerificationResult, EvmHubError> {
        let calldata = format!(
            "0x{SEL_VERIFY_SKILL}{}{}",
            hex::encode(skill_id),
            hex::encode(skill_hash)
        );
        let raw = self
            .eth_call(&self.addresses.aegis_policy_registry, &calldata)
            .await?;
        if raw.len() < 64 {
            return Err(EvmHubError::InvalidResponse(
                "retorno de verifySkill menor que 64 bytes".into(),
            ));
        }
        let valid = raw[31] != 0;
        let mut reason_code = [0u8; 32];
        reason_code.copy_from_slice(&raw[32..64]);
        Ok(SkillVerificationResult { valid, reason_code })
    }

    /// Fixa um skill no `AegisPolicyRegistry` (`pinSkill(bytes32,bytes32)`).
    pub async fn pin_skill(
        &self,
        governance_sender: &str,
        skill_id: [u8; 32],
        skill_hash: [u8; 32],
    ) -> Result<Value, EvmHubError> {
        let calldata = format!(
            "0x{SEL_PIN_SKILL}{}{}",
            hex::encode(skill_id),
            hex::encode(skill_hash)
        );
        self.send_transaction_and_wait(
            governance_sender,
            Some(&self.addresses.aegis_policy_registry),
            &calldata,
        )
        .await
    }

    /// Revoga imediatamente um skill no `AegisPolicyRegistry` (`revokeSkill(bytes32)`).
    pub async fn revoke_skill(
        &self,
        governance_sender: &str,
        skill_id: [u8; 32],
    ) -> Result<Value, EvmHubError> {
        let calldata = format!("0x{SEL_REVOKE_SKILL}{}", hex::encode(skill_id));
        self.send_transaction_and_wait(
            governance_sender,
            Some(&self.addresses.aegis_policy_registry),
            &calldata,
        )
        .await
    }

    /// Submete um reporte de desvio OOD da frota L10 ao gancho
    /// `AegisPolicyRegistry.reportFleetOodShift(bytes32,bytes32,bytes32,uint64)`
    /// com validação fail-closed de remetente e entradas não nulas.
    pub async fn report_fleet_ood_shift(
        &self,
        sender: &str,
        policy_id: [u8; 32],
        instance_id: [u8; 32],
        ood_evidence_digest: [u8; 32],
        epoch: u64,
    ) -> Result<Value, EvmHubError> {
        if sender.trim().is_empty() {
            return Err(EvmHubError::InvalidInput(
                "remetente de reportFleetOodShift não pode ser vazio".into(),
            ));
        }
        FleetOodShiftReport {
            policy_id,
            instance_id,
            ood_evidence_digest,
            epoch,
        }
        .validate()?;

        let calldata = format!(
            "0x{SEL_REPORT_FLEET_OOD_SHIFT}{}{}{}{epoch:064x}",
            hex::encode(policy_id),
            hex::encode(instance_id),
            hex::encode(ood_evidence_digest),
        );
        self.send_transaction_and_wait(
            sender,
            Some(&self.addresses.aegis_policy_registry),
            &calldata,
        )
        .await
    }

    /// Consulta o estágio gradual atual de uma política no `AegisPolicyRegistry`
    /// (`getPolicyStage(bytes32)` -> `uint8`), falhando fechado para `policy_id == [0u8; 32]`.
    pub async fn get_policy_stage(&self, policy_id: [u8; 32]) -> Result<u8, EvmHubError> {
        if policy_id == [0u8; 32] {
            return Err(EvmHubError::InvalidInput(
                "policy_id não pode ser zero ([0u8; 32])".into(),
            ));
        }
        let calldata = format!("0x{SEL_GET_POLICY_STAGE}{}", hex::encode(policy_id));
        let raw = self
            .eth_call(&self.addresses.aegis_policy_registry, &calldata)
            .await?;
        decode_abi_u8(&raw)
    }

    /// Consulta se o disjuntor global do `SafetyPlane` está acionado (`circuitBreakerTripped()`).
    pub async fn is_circuit_breaker_tripped(&self) -> Result<bool, EvmHubError> {
        let raw = self
            .eth_call(
                &self.addresses.safety_plane,
                &format!("0x{SEL_CIRCUIT_BREAKER_TRIPPED}"),
            )
            .await?;
        decode_abi_bool(&raw)
    }

    /// Consulta se o heartbeat Juno `x/clock` v2 está fresco no `SafetyPlane` (`isHeartbeatFresh()`).
    pub async fn is_heartbeat_fresh(&self) -> Result<bool, EvmHubError> {
        let raw = self
            .eth_call(
                &self.addresses.safety_plane,
                &format!("0x{SEL_IS_HEARTBEAT_FRESH}"),
            )
            .await?;
        decode_abi_bool(&raw)
    }

    /// Resolve o endereço imutável de um modelo no `ModelRegistry` (`resolve(bytes32)`).
    pub async fn resolve_model(&self, model_id: [u8; 32]) -> Result<String, EvmHubError> {
        let calldata = format!("0x{SEL_RESOLVE_MODEL}{}", hex::encode(model_id));
        let raw = self
            .eth_call(&self.addresses.model_registry, &calldata)
            .await?;
        if raw.len() < 32 {
            return Err(EvmHubError::InvalidResponse(
                "retorno de resolve(bytes32) inválido".into(),
            ));
        }
        Ok(format!("0x{}", hex::encode(&raw[12..32])))
    }

    /// Consulta o `activeModelId()` no `ModelRegistry`.
    pub async fn active_model_id(&self) -> Result<[u8; 32], EvmHubError> {
        let raw = self
            .eth_call(
                &self.addresses.model_registry,
                &format!("0x{SEL_ACTIVE_MODEL_ID}"),
            )
            .await?;
        decode_abi_bytes32(&raw)
    }

    /// Ancora um recibo no `WormGraphReceiptAnchor` (`anchorReceipt(bytes32,bytes32,bytes32)`).
    pub async fn anchor_receipt(
        &self,
        action_gate_sender: &str,
        receipt_hash: [u8; 32],
        model_id: [u8; 32],
        chat_seed: [u8; 32],
    ) -> Result<Value, EvmHubError> {
        let calldata = format!(
            "0x{SEL_ANCHOR_RECEIPT}{}{}{}",
            hex::encode(receipt_hash),
            hex::encode(model_id),
            hex::encode(chat_seed)
        );
        self.send_transaction_and_wait(
            action_gate_sender,
            Some(&self.addresses.receipt_anchor),
            &calldata,
        )
        .await
    }

    /// Lê o checkpoint MMR mais recente (`mmrRoot()` e `sequence()`) do `WormGraphReceiptAnchor`.
    pub async fn fetch_latest_mmr_checkpoint(&self) -> Result<MmrCheckpoint, EvmHubError> {
        let evm_chain_id = self.chain_id().await?;
        let evm_block_number = self.block_number().await?;

        let root_raw = self
            .eth_call(&self.addresses.receipt_anchor, &format!("0x{SEL_MMR_ROOT}"))
            .await?;
        let root = decode_abi_bytes32(&root_raw)?;

        let seq_raw = self
            .eth_call(&self.addresses.receipt_anchor, &format!("0x{SEL_SEQUENCE}"))
            .await?;
        let leaf_count = decode_abi_u64(&seq_raw)?;

        Ok(MmrCheckpoint {
            root,
            leaf_count,
            evm_chain_id,
            evm_block_number,
        })
    }
}

#[async_trait]
impl FleetOodDemotionReporter for EvmGovernanceHubClient {
    async fn report_fleet_ood_shift(
        &self,
        policy_id: [u8; 32],
        instance_id: [u8; 32],
        ood_evidence_digest: [u8; 32],
        epoch: u64,
    ) -> Result<String, EvmHubError> {
        let sender = self
            .ood_reporter_sender
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                EvmHubError::InvalidInput(
                    "remetente autorizado (with_ood_reporter_sender) não configurado para reportFleetOodShift"
                        .into(),
                )
            })?;
        let receipt = EvmGovernanceHubClient::report_fleet_ood_shift(
            self,
            sender,
            policy_id,
            instance_id,
            ood_evidence_digest,
            epoch,
        )
        .await?;
        receipt
            .get("transactionHash")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                EvmHubError::InvalidResponse(
                    "recibo de reportFleetOodShift sem transactionHash".into(),
                )
            })
    }

    async fn get_policy_stage(&self, policy_id: [u8; 32]) -> Result<u8, EvmHubError> {
        EvmGovernanceHubClient::get_policy_stage(self, policy_id).await
    }
}

/// Calcula o discriminador Anchor de 8 bytes para `global:post_mmr_root`.
pub fn anchor_post_mmr_root_discriminator() -> [u8; 8] {
    let hash = Sha256::digest(b"global:post_mmr_root");
    let mut disc = [0u8; 8];
    disc.copy_from_slice(&hash[..8]);
    disc
}

/// Constrói o payload binário canônico de 48 bytes da instrução `post_mmr_root(root, leaf_count)`
/// compatível com `arkhe-solana/programs/arkhe-verify/src/lib.rs`.
pub fn encode_post_mmr_root_instruction_data(root: [u8; 32], leaf_count: u64) -> [u8; 48] {
    let mut buf = [0u8; 48];
    buf[..8].copy_from_slice(&anchor_post_mmr_root_discriminator());
    buf[8..40].copy_from_slice(&root);
    buf[40..48].copy_from_slice(&leaf_count.to_le_bytes());
    buf
}

/// Relayer assíncrono que observa checkpoints MMR do hub EVM e ancora na Solana (`arkhe-verify`).
#[derive(Debug, Clone)]
pub struct SolanaMmrRelayer {
    solana_rpc_url: String,
    program_id: String,
    authority_pubkey: String,
    last_relayed_leaf_count: u64,
    http: Client,
}

impl SolanaMmrRelayer {
    /// Cria um novo relayer apontando para `solana_rpc_url` e o programa `arkhe-verify`,
    /// com cliente HTTP endurecido (`Policy::none()` e timeouts explícitos).
    pub fn new(
        solana_rpc_url: impl Into<String>,
        authority_pubkey: impl Into<String>,
    ) -> Result<Self, EvmHubError> {
        Self::new_with_timeouts(
            solana_rpc_url,
            authority_pubkey,
            DEFAULT_EVM_HTTP_CONNECT_TIMEOUT,
            DEFAULT_EVM_HTTP_REQUEST_TIMEOUT,
        )
    }

    /// Cria um novo relayer Solana MMR com timeouts HTTP explícitos e sem redirecionamentos.
    pub fn new_with_timeouts(
        solana_rpc_url: impl Into<String>,
        authority_pubkey: impl Into<String>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, EvmHubError> {
        let http = build_hardened_http_client(connect_timeout, request_timeout)?;
        Ok(Self {
            solana_rpc_url: solana_rpc_url.into(),
            program_id: ARKHE_VERIFY_PROGRAM_ID.to_string(),
            authority_pubkey: authority_pubkey.into(),
            last_relayed_leaf_count: 0,
            http,
        })
    }

    /// Retorna a última contagem de folhas ancorada com sucesso na Solana.
    pub fn last_relayed_leaf_count(&self) -> u64 {
        self.last_relayed_leaf_count
    }

    /// Valida os invariantes de `arkhe-verify::validate_mmr_root_update` e monta a instrução.
    pub fn build_instruction(
        &self,
        checkpoint: &MmrCheckpoint,
    ) -> Result<SolanaPostMmrRootInstruction, EvmHubError> {
        if checkpoint.root == [0u8; 32] {
            return Err(EvmHubError::InvalidCheckpoint(
                "raiz MMR não pode ser zero".into(),
            ));
        }
        if checkpoint.leaf_count == 0 {
            return Err(EvmHubError::InvalidCheckpoint(
                "leaf_count deve ser maior que zero".into(),
            ));
        }
        if checkpoint.leaf_count < self.last_relayed_leaf_count {
            return Err(EvmHubError::InvalidCheckpoint(format!(
                "regressão monotônica de leaf_count: {} < {}",
                checkpoint.leaf_count, self.last_relayed_leaf_count
            )));
        }

        let data = encode_post_mmr_root_instruction_data(checkpoint.root, checkpoint.leaf_count);
        Ok(SolanaPostMmrRootInstruction {
            program_id: self.program_id.clone(),
            pda_seed: String::from_utf8_lossy(MMR_ROOT_PDA_SEED).to_string(),
            authority: self.authority_pubkey.clone(),
            root_hex: format!("0x{}", hex::encode(checkpoint.root)),
            leaf_count: checkpoint.leaf_count,
            instruction_data_hex: format!("0x{}", hex::encode(data)),
        })
    }

    /// Submete de forma assíncrona um checkpoint MMR via `post_mmr_root` ao endpoint Solana RPC.
    pub async fn relay_checkpoint(
        &mut self,
        checkpoint: &MmrCheckpoint,
    ) -> Result<SolanaRelayReceipt, EvmHubError> {
        let instruction = self.build_instruction(checkpoint)?;
        let rpc_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "arkhe_postMmrRoot",
            "params": [{
                "programId": instruction.program_id,
                "pdaSeed": instruction.pda_seed,
                "authority": instruction.authority,
                "root": instruction.root_hex,
                "leafCount": instruction.leaf_count,
                "instructionData": instruction.instruction_data_hex,
                "evmChainId": checkpoint.evm_chain_id,
                "evmBlockNumber": checkpoint.evm_block_number,
            }]
        });

        let req = arkhe_telemetry::apply_w3c_trace_headers(
            self.http.post(&self.solana_rpc_url).json(&rpc_body),
            |_, _| false,
            |req, name, value| req.header(name, value),
        );
        let http_resp = req.send().await?.error_for_status()?;
        let resp = read_rpc_json_bounded(http_resp, MAX_GOVERNANCE_RPC_RESPONSE_BYTES).await?;

        if let Some(err) = resp.get("error") {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
            let message = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("erro Solana RPC desconhecido")
                .to_string();
            return Err(EvmHubError::Rpc { code, message });
        }

        let signature = resp
            .get("result")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                EvmHubError::InvalidResponse("assinatura Solana ausente na resposta".into())
            })?
            .to_string();

        self.last_relayed_leaf_count = checkpoint.leaf_count;

        Ok(SolanaRelayReceipt {
            signature,
            root: checkpoint.root,
            leaf_count: checkpoint.leaf_count,
            instruction,
        })
    }

    /// Executa um ciclo assíncrono de sincronização: consulta o hub EVM e ancora na Solana
    /// apenas se houver novo checkpoint MMR (`leaf_count > last_relayed_leaf_count`).
    pub async fn sync_once(
        &mut self,
        evm_client: &EvmGovernanceHubClient,
    ) -> Result<Option<SolanaRelayReceipt>, EvmHubError> {
        let checkpoint = evm_client.fetch_latest_mmr_checkpoint().await?;
        if checkpoint.leaf_count == 0
            || checkpoint.root == [0u8; 32]
            || checkpoint.leaf_count <= self.last_relayed_leaf_count
        {
            return Ok(None);
        }
        let receipt = self.relay_checkpoint(&checkpoint).await?;
        Ok(Some(receipt))
    }
}

fn parse_hex_u64(hex_str: &str) -> Result<u64, EvmHubError> {
    let trimmed = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    u64::from_str_radix(trimmed, 16)
        .map_err(|e| EvmHubError::InvalidResponse(format!("hex u64 inválido '{hex_str}': {e}")))
}

fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>, EvmHubError> {
    let trimmed = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    hex::decode(trimmed)
        .map_err(|e| EvmHubError::InvalidResponse(format!("hex bytes inválido: {e}")))
}

fn decode_abi_bool(raw: &[u8]) -> Result<bool, EvmHubError> {
    if raw.len() < 32 {
        return Err(EvmHubError::InvalidResponse(
            "retorno ABI bool menor que 32 bytes".into(),
        ));
    }
    Ok(raw[31] != 0)
}

fn decode_abi_bytes32(raw: &[u8]) -> Result<[u8; 32], EvmHubError> {
    if raw.len() < 32 {
        return Err(EvmHubError::InvalidResponse(
            "retorno ABI bytes32 menor que 32 bytes".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[..32]);
    Ok(out)
}

fn decode_abi_u8(raw: &[u8]) -> Result<u8, EvmHubError> {
    if raw.len() < 32 {
        return Err(EvmHubError::InvalidResponse(
            "retorno ABI uint8 menor que 32 bytes".into(),
        ));
    }
    if raw[..31].iter().any(|&b| b != 0) {
        return Err(EvmHubError::InvalidResponse(
            "retorno ABI uint8 excede 8 bits".into(),
        ));
    }
    Ok(raw[31])
}

fn decode_abi_u64(raw: &[u8]) -> Result<u64, EvmHubError> {
    if raw.len() < 32 {
        return Err(EvmHubError::InvalidResponse(
            "retorno ABI uint64 menor que 32 bytes".into(),
        ));
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&raw[24..32]);
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_mmr_root_instruction_encoding_matches_anchor_layout() {
        let root = [0xABu8; 32];
        let leaf_count = 42u64;
        let data = encode_post_mmr_root_instruction_data(root, leaf_count);
        assert_eq!(data.len(), 48);
        assert_eq!(&data[..8], &anchor_post_mmr_root_discriminator());
        assert_eq!(&data[8..40], &root);
        assert_eq!(&data[40..48], &42u64.to_le_bytes());
    }

    #[test]
    fn relayer_rejects_zero_root_and_non_monotonic_leaf_count() {
        let mut relayer = SolanaMmrRelayer::new("http://127.0.0.1:8899", "Authority111111111111")
            .expect("relayer HTTP endurecido deve inicializar");
        let zero_cp = MmrCheckpoint {
            root: [0u8; 32],
            leaf_count: 1,
            evm_chain_id: 31337,
            evm_block_number: 1,
        };
        assert!(matches!(
            relayer.build_instruction(&zero_cp),
            Err(EvmHubError::InvalidCheckpoint(_))
        ));

        relayer.last_relayed_leaf_count = 5;
        let regressed = MmrCheckpoint {
            root: [0x11u8; 32],
            leaf_count: 4,
            evm_chain_id: 31337,
            evm_block_number: 2,
        };
        assert!(matches!(
            relayer.build_instruction(&regressed),
            Err(EvmHubError::InvalidCheckpoint(_))
        ));
    }

    #[test]
    fn fleet_ood_shift_report_rejects_zero_inputs_fail_closed() {
        let valid = FleetOodShiftReport {
            policy_id: [0x11u8; 32],
            instance_id: [0x22u8; 32],
            ood_evidence_digest: [0x33u8; 32],
            epoch: 7,
        };
        assert!(valid.validate().is_ok());

        let zero_policy = FleetOodShiftReport {
            policy_id: [0u8; 32],
            ..valid
        };
        assert!(matches!(
            zero_policy.validate(),
            Err(EvmHubError::InvalidInput(_))
        ));

        let zero_instance = FleetOodShiftReport {
            instance_id: [0u8; 32],
            ..valid
        };
        assert!(matches!(
            zero_instance.validate(),
            Err(EvmHubError::InvalidInput(_))
        ));

        let zero_digest = FleetOodShiftReport {
            ood_evidence_digest: [0u8; 32],
            ..valid
        };
        assert!(matches!(
            zero_digest.validate(),
            Err(EvmHubError::InvalidInput(_))
        ));
    }

    #[test]
    fn fleet_ood_abi_selectors_match_aegis_policy_registry_signatures() {
        let report_sel = arkhe_lease_distributor::keccak256_bytes(
            b"reportFleetOodShift(bytes32,bytes32,bytes32,uint64)",
        );
        let stage_sel = arkhe_lease_distributor::keccak256_bytes(b"getPolicyStage(bytes32)");
        assert_eq!(SEL_REPORT_FLEET_OOD_SHIFT, hex::encode(&report_sel[..4]));
        assert_eq!(SEL_GET_POLICY_STAGE, hex::encode(&stage_sel[..4]));
    }

    #[test]
    fn hardened_http_client_rejects_zero_timeouts() {
        let addrs = EvmHubAddresses {
            action_gate: String::new(),
            safety_plane: String::new(),
            aegis_policy_registry: "0x0000000000000000000000000000000000000001".into(),
            model_registry: String::new(),
            wavs_sgx_tee_verifier: String::new(),
            receipt_anchor: String::new(),
        };
        assert!(matches!(
            EvmGovernanceHubClient::new_with_timeouts(
                "http://127.0.0.1:8545",
                addrs.clone(),
                Duration::ZERO,
                Duration::from_secs(5),
            ),
            Err(EvmHubError::InvalidInput(_))
        ));
        assert!(matches!(
            EvmGovernanceHubClient::new_with_timeouts(
                "http://127.0.0.1:8545",
                addrs,
                Duration::from_secs(5),
                Duration::ZERO,
            ),
            Err(EvmHubError::InvalidInput(_))
        ));
        assert!(matches!(
            SolanaMmrRelayer::new_with_timeouts(
                "http://127.0.0.1:8899",
                "Authority111111111111",
                Duration::ZERO,
                Duration::from_secs(5),
            ),
            Err(EvmHubError::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn evm_client_rejects_http_redirects_fail_closed() {
        use axum::{http::StatusCode, response::Redirect, routing::post, Router};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/", post(|| async { Redirect::temporary("/target") }))
            .route("/target", post(|| async { (StatusCode::OK, "{}") }));
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = EvmGovernanceHubClient::new(
            format!("http://{addr}/"),
            EvmHubAddresses {
                action_gate: String::new(),
                safety_plane: String::new(),
                aegis_policy_registry: "0x0000000000000000000000000000000000000001".into(),
                model_registry: String::new(),
                wavs_sgx_tee_verifier: String::new(),
                receipt_anchor: String::new(),
            },
        )
        .expect("cliente endurecido deve inicializar");

        let err = client
            .chain_id()
            .await
            .expect_err("redirecionamento HTTP 307 deve falhar fechado com Policy::none()");
        assert!(
            matches!(err, EvmHubError::Transport(_)),
            "esperado EvmHubError::Transport para redirect bloqueado, obtido: {err:?}"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn evm_and_solana_clients_reject_oversized_response_bodies_fail_closed() {
        use axum::{body::Body, http::StatusCode, response::IntoResponse, routing::post, Router};

        fn build_oversized_json_rpc(result_json: &str) -> String {
            let prefix = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result_json},"padding":""#);
            let suffix = r#""}"#;
            let pad_len = MAX_GOVERNANCE_RPC_RESPONSE_BYTES
                .saturating_sub(prefix.len() + suffix.len())
                + 1024;
            let mut body = String::with_capacity(prefix.len() + pad_len + suffix.len());
            body.push_str(&prefix);
            body.extend(std::iter::repeat_n('a', pad_len));
            body.push_str(suffix);
            assert!(body.len() > MAX_GOVERNANCE_RPC_RESPONSE_BYTES);
            body
        }

        fn into_chunked_response(payload: String) -> impl IntoResponse {
            let chunks: Vec<Result<Vec<u8>, std::io::Error>> = payload
                .into_bytes()
                .chunks(64 * 1024)
                .map(|chunk| Ok(chunk.to_vec()))
                .collect();
            (
                StatusCode::OK,
                Body::from_stream(tokio_stream::iter(chunks)),
            )
        }

        let evm_oversized = build_oversized_json_rpc(r#""0x1""#);
        let evm_cl_payload = evm_oversized.clone();
        let evm_chunked_payload = evm_oversized;

        let solana_oversized = build_oversized_json_rpc(r#""5MockSig1111111111111111111111""#);
        let solana_cl_payload = solana_oversized.clone();
        let solana_chunked_payload = solana_oversized;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new()
            .route(
                "/evm-content-length",
                post(move || {
                    let body = evm_cl_payload.clone();
                    async move { (StatusCode::OK, body) }
                }),
            )
            .route(
                "/evm-chunked",
                post(move || {
                    let body = evm_chunked_payload.clone();
                    async move { into_chunked_response(body) }
                }),
            )
            .route(
                "/solana-content-length",
                post(move || {
                    let body = solana_cl_payload.clone();
                    async move { (StatusCode::OK, body) }
                }),
            )
            .route(
                "/solana-chunked",
                post(move || {
                    let body = solana_chunked_payload.clone();
                    async move { into_chunked_response(body) }
                }),
            );
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let addrs = EvmHubAddresses {
            action_gate: String::new(),
            safety_plane: String::new(),
            aegis_policy_registry: "0x0000000000000000000000000000000000000001".into(),
            model_registry: String::new(),
            wavs_sgx_tee_verifier: String::new(),
            receipt_anchor: String::new(),
        };

        for path in ["/evm-content-length", "/evm-chunked"] {
            let evm_client =
                EvmGovernanceHubClient::new(format!("http://{addr}{path}"), addrs.clone())
                    .expect("cliente EVM endurecido deve inicializar");
            let err = evm_client.chain_id().await.expect_err(
                "resposta EVM acima de MAX_GOVERNANCE_RPC_RESPONSE_BYTES deve falhar fechado",
            );
            assert!(
                matches!(err, EvmHubError::InvalidResponse(_)),
                "esperado EvmHubError::InvalidResponse para {path}, obtido: {err:?}"
            );
        }

        let checkpoint = MmrCheckpoint {
            root: [0xABu8; 32],
            leaf_count: 1,
            evm_chain_id: 31337,
            evm_block_number: 10,
        };

        for path in ["/solana-content-length", "/solana-chunked"] {
            let mut relayer =
                SolanaMmrRelayer::new(format!("http://{addr}{path}"), "Authority111111111111")
                    .expect("relayer Solana endurecido deve inicializar");
            let err = relayer.relay_checkpoint(&checkpoint).await.expect_err(
                "resposta Solana acima de MAX_GOVERNANCE_RPC_RESPONSE_BYTES deve falhar fechado",
            );
            assert!(
                matches!(err, EvmHubError::InvalidResponse(_)),
                "esperado EvmHubError::InvalidResponse para {path}, obtido: {err:?}"
            );
            assert_eq!(
                relayer.last_relayed_leaf_count, 0,
                "last_relayed_leaf_count não deve avançar quando a resposta excede o limite ({path})"
            );
        }

        handle.abort();
    }
}
