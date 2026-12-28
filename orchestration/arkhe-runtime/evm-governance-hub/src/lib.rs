//! Cliente único de governança EVM (`contracts/agievm/src/`) e relayer assíncrono de
//! checkpoints MMR para Solana (`arkhe-solana/programs/arkhe-verify/src/lib.rs`).
//!
//! Este módulo consolida o acesso do `arkhe-runtime` ao hub EVM autoritativo:
//! - Consultas e transações JSON-RPC tipadas para `AegisPolicyRegistry`, `SafetyPlane`,
//!   `ModelRegistry`, `ActionGate`, `WavsSgxTeeVerifier` e `WormGraphReceiptAnchor`;
//! - Relayer assíncrono que lê `(mmrRoot, sequence)` do hub EVM e ancora checkpoints
//!   monotônicos via instrução `post_mmr_root(root: [u8; 32], leaf_count: u64)` no programa
//!   Solana `arkhe-verify`.

use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use thiserror::Error;

/// Timeout padrão de conexão HTTP para o cliente EVM e o relayer Solana.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout padrão total de requisição HTTP para o cliente EVM e o relayer Solana.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Limite máximo (4 MiB) para o corpo de respostas JSON-RPC.
pub const MAX_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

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

    #[error("URL RPC inválida ou bloqueada pela política de egresso: {0}")]
    InvalidUrl(String),

    #[error("resposta JSON-RPC excede o limite máximo de {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
}

/// Valida uma URL RPC contra credenciais embutidas, esquemas não suportados e
/// endereços link-local/metadata (SSRF fail-closed) delegando à política canônica
/// [`arkhe_core::egress::validate_rpc_or_http_endpoint`].
pub fn validate_rpc_url(raw: &str) -> Result<String, EvmHubError> {
    arkhe_core::egress::validate_rpc_or_http_endpoint(raw, true)
        .map(|parsed| parsed.to_string())
        .map_err(|e| EvmHubError::InvalidUrl(e.to_string()))
}

/// Constrói um cliente HTTP endurecido canônico via [`arkhe_core::egress::build_hardened_http_client`]
/// com timeouts explícitos, `.no_proxy()`, `SafeEgressResolver` e redirecionamentos desabilitados.
pub fn build_hardened_http_client() -> Result<Client, EvmHubError> {
    arkhe_core::egress::build_hardened_http_client(
        DEFAULT_REQUEST_TIMEOUT,
        DEFAULT_CONNECT_TIMEOUT,
        true,
    )
    .map_err(EvmHubError::Transport)
}

fn apply_trace_headers(req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    arkhe_telemetry::apply_w3c_trace_headers(
        req,
        |_, _| false,
        |req, name, value| req.header(name, value),
    )
}

async fn read_json_bounded(response: Response, max_bytes: usize) -> Result<Value, EvmHubError> {
    let status = response.status();
    if status.is_redirection() {
        return Err(EvmHubError::InvalidResponse(format!(
            "redirecionamento HTTP bloqueado (status={})",
            status.as_u16()
        )));
    }
    let mut response = response.error_for_status()?;
    if let Some(content_length) = response.content_length() {
        if content_length > max_bytes as u64 {
            return Err(EvmHubError::ResponseTooLarge { max_bytes });
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(EvmHubError::ResponseTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf)
        .map_err(|e| EvmHubError::InvalidResponse(format!("JSON inválido na resposta RPC: {e}")))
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
}

impl EvmGovernanceHubClient {
    /// Cria uma nova instância endurecida do cliente único validando `rpc_url` e
    /// desabilitando redirecionamentos HTTP (fail-closed).
    pub fn try_new(
        rpc_url: impl Into<String>,
        addresses: EvmHubAddresses,
    ) -> Result<Self, EvmHubError> {
        let validated_url = validate_rpc_url(&rpc_url.into())?;
        let http = build_hardened_http_client()?;
        Ok(Self {
            rpc_url: validated_url,
            addresses,
            http,
        })
    }

    /// Cria uma nova instância do cliente único apontando para `rpc_url` e os endereços do hub EVM.
    ///
    /// # Panics
    /// Entra em pânico (fail-closed) se `rpc_url` for inválida/bloqueada ou se o cliente HTTP
    /// endurecido não puder ser construído. Prefira [`Self::try_new`] para tratamento de erro.
    pub fn new(rpc_url: impl Into<String>, addresses: EvmHubAddresses) -> Self {
        Self::try_new(rpc_url, addresses)
            .expect("URL RPC inválida ou falha ao inicializar cliente HTTP endurecido")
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
        let req = apply_trace_headers(self.http.post(&self.rpc_url).json(&payload));
        let response = req.send().await?;
        let resp = read_json_bounded(response, MAX_RPC_RESPONSE_BYTES).await?;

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
    /// Cria um novo relayer endurecido validando `solana_rpc_url` e desabilitando
    /// redirecionamentos HTTP (fail-closed).
    pub fn try_new(
        solana_rpc_url: impl Into<String>,
        authority_pubkey: impl Into<String>,
    ) -> Result<Self, EvmHubError> {
        let validated_url = validate_rpc_url(&solana_rpc_url.into())?;
        let http = build_hardened_http_client()?;
        Ok(Self {
            solana_rpc_url: validated_url,
            program_id: ARKHE_VERIFY_PROGRAM_ID.to_string(),
            authority_pubkey: authority_pubkey.into(),
            last_relayed_leaf_count: 0,
            http,
        })
    }

    /// Cria um novo relayer apontando para `solana_rpc_url` e o programa `arkhe-verify`.
    ///
    /// # Panics
    /// Entra em pânico (fail-closed) se `solana_rpc_url` for inválida/bloqueada ou se o cliente
    /// HTTP endurecido não puder ser construído. Prefira [`Self::try_new`] para tratamento de erro.
    pub fn new(solana_rpc_url: impl Into<String>, authority_pubkey: impl Into<String>) -> Self {
        Self::try_new(solana_rpc_url, authority_pubkey)
            .expect("URL Solana RPC inválida ou falha ao inicializar cliente HTTP endurecido")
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

        let req = apply_trace_headers(self.http.post(&self.solana_rpc_url).json(&rpc_body));
        let response = req.send().await?;
        let resp = read_json_bounded(response, MAX_RPC_RESPONSE_BYTES).await?;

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
        let mut relayer = SolanaMmrRelayer::new("http://127.0.0.1:8899", "Authority111111111111");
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
    fn validate_rpc_url_rejects_credentials_link_local_and_bad_schemes() {
        assert!(validate_rpc_url("http://127.0.0.1:8545").is_ok());
        assert!(validate_rpc_url("https://rpc.arkhe.example/v1").is_ok());

        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://rpc.arkhe.example",
            "http://user:pass@127.0.0.1:8545",
            "https://token@rpc.arkhe.example",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]:8545",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://0.0.0.0:8545",
        ] {
            assert!(
                matches!(validate_rpc_url(bad), Err(EvmHubError::InvalidUrl(_))),
                "URL deveria ter sido rejeitada: {bad}"
            );
        }
    }

    async fn init_test_telemetry() {
        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-evm-governance-hub-test", "info").await;
            })
            .await;
    }

    fn assert_valid_w3c_trace_headers(
        headers: &axum::http::HeaderMap,
        expected_trace_id: &str,
        expected_tracestate: &str,
        label: &str,
    ) {
        let traceparent = headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("{label}: cabeçalho traceparent ausente: {headers:?}"));
        let parts: Vec<&str> = traceparent.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "{label}: traceparent deve seguir 00-<trace_id>-<span_id>-01, obtido: {traceparent}"
        );
        assert_eq!(
            parts[0], "00",
            "{label}: versão W3C inválida em {traceparent}"
        );
        assert_eq!(
            parts[1], expected_trace_id,
            "{label}: trace_id divergente em {traceparent}"
        );
        assert_eq!(
            parts[2].len(),
            16,
            "{label}: span_id deve ter 16 dígitos hex em {traceparent}"
        );
        assert!(
            parts[2].chars().all(|c| c.is_ascii_hexdigit()) && parts[2] != "0000000000000000",
            "{label}: span_id inválido em {traceparent}"
        );
        assert_eq!(
            parts[3], "01",
            "{label}: trace-flags esperado 01 em {traceparent}"
        );

        let tracestate = headers.get("tracestate").and_then(|v| v.to_str().ok());
        assert_eq!(
            tracestate,
            Some(expected_tracestate),
            "{label}: cabeçalho tracestate divergente"
        );
    }

    #[tokio::test]
    async fn rpc_call_propagates_w3c_traceparent_header() {
        use axum::{http::HeaderMap, routing::post, Json, Router};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;
        use tracing::Instrument;

        init_test_telemetry().await;

        let captured: Arc<Mutex<Option<HeaderMap>>> = Arc::new(Mutex::new(None));
        let captured_srv = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let router = Router::new().route(
            "/",
            post(move |headers: HeaderMap| {
                let captured = Arc::clone(&captured_srv);
                async move {
                    *captured.lock().unwrap() = Some(headers);
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": "0x7a69"
                    }))
                }
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let expected_tracestate = "arkhe=evm-governance-hub-rpc";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("evm_governance_hub.rpc_call_test");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let client = EvmGovernanceHubClient::try_new(
            format!("http://{addr}/"),
            EvmHubAddresses {
                action_gate: String::new(),
                safety_plane: String::new(),
                aegis_policy_registry: String::new(),
                model_registry: String::new(),
                wavs_sgx_tee_verifier: String::new(),
                receipt_anchor: String::new(),
            },
        )
        .expect("cliente EVM loopback válido");

        let result = client
            .rpc_call("eth_chainId", json!([]))
            .instrument(span)
            .await
            .expect("chamada JSON-RPC deve suceder");
        assert_eq!(result, json!("0x7a69"));

        server.abort();

        let headers = captured
            .lock()
            .unwrap()
            .clone()
            .expect("servidor mock JSON-RPC não recebeu requisição");
        assert_valid_w3c_trace_headers(
            &headers,
            expected_trace_id,
            expected_tracestate,
            "EvmGovernanceHubClient::rpc_call",
        );
    }

    #[tokio::test]
    async fn relay_checkpoint_propagates_w3c_traceparent_header() {
        use axum::{http::HeaderMap, routing::post, Json, Router};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;
        use tracing::Instrument;

        init_test_telemetry().await;

        let captured: Arc<Mutex<Option<HeaderMap>>> = Arc::new(Mutex::new(None));
        let captured_srv = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let router = Router::new().route(
            "/",
            post(move |headers: HeaderMap| {
                let captured = Arc::clone(&captured_srv);
                async move {
                    *captured.lock().unwrap() = Some(headers);
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": "5MockSig1111111111111111111111"
                    }))
                }
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let expected_trace_id = "9af92f3577b34da6a3ce929d0e0e4736";
        let expected_tracestate = "arkhe=solana-mmr-relayer";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("solana_mmr_relayer.relay_checkpoint_test");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let mut relayer =
            SolanaMmrRelayer::try_new(format!("http://{addr}/"), "Authority111111111111")
                .expect("relayer Solana loopback válido");
        let checkpoint = MmrCheckpoint {
            root: [0xABu8; 32],
            leaf_count: 7,
            evm_chain_id: 31337,
            evm_block_number: 42,
        };

        let receipt = relayer
            .relay_checkpoint(&checkpoint)
            .instrument(span)
            .await
            .expect("relay_checkpoint deve suceder");
        assert_eq!(receipt.signature, "5MockSig1111111111111111111111");
        assert_eq!(relayer.last_relayed_leaf_count(), 7);

        server.abort();

        let headers = captured
            .lock()
            .unwrap()
            .clone()
            .expect("servidor mock do relayer não recebeu requisição");
        assert_valid_w3c_trace_headers(
            &headers,
            expected_trace_id,
            expected_tracestate,
            "SolanaMmrRelayer::relay_checkpoint",
        );
    }
}
