//! Clientes JSON-RPC com consenso de quórum de finalidade para Bitcoin, Ethereum e Solana.

use crate::witness::{
    build_hardened_http_client, is_loopback_endpoint, read_http_body_bounded,
    validate_egress_endpoint, MAX_WITNESS_RESPONSE_BYTES,
};
use crate::GatewayError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use tracing::Instrument;

/// Configuração de quórum de endpoints RPC independentes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcQuorumConfig {
    pub endpoints: Vec<String>,
    pub min_agreement: usize,
    pub timeout_ms: u64,
}

impl RpcQuorumConfig {
    pub fn validate(&self) -> Result<(), GatewayError> {
        if self.endpoints.is_empty() {
            return Err(GatewayError::RpcQuorum(
                "lista de endpoints RPC vazia".into(),
            ));
        }
        if self.min_agreement == 0 || self.min_agreement > self.endpoints.len() {
            return Err(GatewayError::RpcQuorum(
                "limiar min_agreement inválido para os endpoints configurados".into(),
            ));
        }
        for endpoint in &self.endpoints {
            validate_egress_endpoint(endpoint, "endpoint RPC").map_err(GatewayError::RpcQuorum)?;
        }
        Ok(())
    }

    fn allows_loopback(&self) -> bool {
        !self.endpoints.is_empty() && self.endpoints.iter().all(|e| is_loopback_endpoint(e))
    }

    fn http_client(&self) -> Result<reqwest::Client, GatewayError> {
        build_hardened_http_client(
            Duration::from_millis(self.timeout_ms.max(500)),
            self.allows_loopback(),
        )
        .map_err(GatewayError::RpcQuorum)
    }

    /// Verifica em paralelo se pelo menos `min_agreement` endpoints RPC estão alcançáveis.
    pub async fn health_check(&self) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let Ok(client) = build_hardened_http_client(
            Duration::from_millis(self.timeout_ms.clamp(250, 1500)),
            self.allows_loopback(),
        ) else {
            return false;
        };
        let trace_headers = arkhe_telemetry::current_w3c_headers();
        let mut set = tokio::task::JoinSet::new();
        for endpoint in &self.endpoints {
            let client = client.clone();
            let endpoint = endpoint.clone();
            let trace_headers = trace_headers.clone();
            set.spawn(
                async move {
                    let mut req = client.head(&endpoint);
                    for (name, value) in &trace_headers {
                        req = req.header(*name, value);
                    }
                    match req.send().await {
                        Ok(resp) => {
                            !resp.status().is_server_error() && !resp.status().is_redirection()
                        }
                        Err(_) => false,
                    }
                }
                .in_current_span(),
            );
        }
        let mut healthy = 0usize;
        while let Some(res) = set.join_next().await {
            if matches!(res, Ok(true)) {
                healthy += 1;
            }
        }
        healthy >= self.min_agreement
    }

    /// Verifica em paralelo se pelo menos `min_agreement` endpoints RPC respondem ao método JSON-RPC.
    pub async fn check_quorum_readiness(&self, method: &str) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let Ok(client) = build_hardened_http_client(
            Duration::from_millis(self.timeout_ms.clamp(250, 1500)),
            self.allows_loopback(),
        ) else {
            return false;
        };
        let trace_headers = arkhe_telemetry::current_w3c_headers();
        let mut set = tokio::task::JoinSet::new();
        for endpoint in &self.endpoints {
            let client = client.clone();
            let endpoint = endpoint.clone();
            let method = method.to_string();
            let trace_headers = trace_headers.clone();
            set.spawn(
                async move {
                    json_rpc_call_with_trace_headers(
                        &client,
                        &endpoint,
                        &method,
                        json!([]),
                        &trace_headers,
                    )
                    .await
                    .is_ok()
                }
                .in_current_span(),
            );
        }
        let mut healthy = 0usize;
        while let Some(res) = set.join_next().await {
            if matches!(res, Ok(true)) {
                healthy += 1;
            }
        }
        healthy >= self.min_agreement
    }
}

/// Fatos on-chain finalizados e acordados pelo quórum RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedObservation {
    pub tx_id: String,
    pub finalized_block_hash: String,
    pub finalized_block_height: u64,
    pub state_root_or_proof_digest: String,
}

async fn json_rpc_call(
    client: &reqwest::Client,
    endpoint: &str,
    method: &str,
    params: Value,
) -> Result<Value, GatewayError> {
    let trace_headers = arkhe_telemetry::current_w3c_headers();
    json_rpc_call_with_trace_headers(client, endpoint, method, params, &trace_headers).await
}

async fn json_rpc_call_with_trace_headers(
    client: &reqwest::Client,
    endpoint: &str,
    method: &str,
    params: Value,
    trace_headers: &[(&'static str, String)],
) -> Result<Value, GatewayError> {
    let endpoint =
        validate_egress_endpoint(endpoint, "endpoint RPC").map_err(GatewayError::RpcQuorum)?;
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let mut req = client.post(&endpoint).json(&payload);
    for (name, value) in trace_headers {
        req = req.header(*name, value);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| GatewayError::RpcQuorum(format!("falha RPC {endpoint}: {e}")))?;
    if !resp.status().is_success() {
        return Err(GatewayError::RpcQuorum(format!(
            "HTTP {} em {endpoint}",
            resp.status()
        )));
    }
    let raw = read_http_body_bounded(resp, MAX_WITNESS_RESPONSE_BYTES, "resposta RPC")
        .await
        .map_err(GatewayError::RpcQuorum)?;
    let body: Value = arkhe_verify_core::parse_json_value_no_duplicate_keys(&raw)
        .map_err(|e| GatewayError::RpcQuorum(format!("JSON inválido em {endpoint}: {e}")))?;
    if let Some(err) = body.get("error").filter(|v| !v.is_null()) {
        return Err(GatewayError::RpcQuorum(format!(
            "erro RPC {method} em {endpoint}: {err}"
        )));
    }
    body.get("result")
        .cloned()
        .ok_or_else(|| GatewayError::RpcQuorum(format!("resultado ausente em {endpoint}")))
}

fn select_quorum<T: Ord + Clone>(
    observations: Vec<T>,
    min_agreement: usize,
) -> Result<T, GatewayError> {
    let mut counts: BTreeMap<T, usize> = BTreeMap::new();
    for item in observations {
        *counts.entry(item).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .find(|(_, count)| *count >= min_agreement)
        .map(|(item, _)| item)
        .ok_or_else(|| {
            GatewayError::RpcQuorum(format!(
                "consenso de finalidade não atingido (mínimo {min_agreement})"
            ))
        })
}

/// Parâmetros de ancoragem Bitcoin (`OP_RETURN`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinAnchorInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tx_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default = "default_btc_confirmations")]
    pub min_confirmations: u64,
}

fn default_btc_confirmations() -> u64 {
    6
}

/// Quórum RPC Bitcoin Core / regtest.
#[derive(Debug, Clone)]
pub struct BitcoinRpcQuorum {
    pub config: RpcQuorumConfig,
}

impl BitcoinRpcQuorum {
    pub async fn broadcast_and_finalize(
        &self,
        input: &BitcoinAnchorInput,
    ) -> Result<FinalizedObservation, GatewayError> {
        self.config.validate()?;
        let client = self.config.http_client()?;

        let tx_id = if let Some(raw_tx) = &input.raw_tx_hex {
            let mut broadcast_id = None;
            for endpoint in &self.config.endpoints {
                if let Ok(res) =
                    json_rpc_call(&client, endpoint, "sendrawtransaction", json!([raw_tx])).await
                {
                    if let Some(id) = res.as_str() {
                        broadcast_id = Some(id.to_string());
                        break;
                    }
                }
            }
            broadcast_id.ok_or_else(|| {
                GatewayError::RpcQuorum("nenhum endpoint Bitcoin aceitou sendrawtransaction".into())
            })?
        } else if let Some(existing) = &input.tx_id {
            existing.clone()
        } else {
            return Err(GatewayError::InvalidRequest(
                "Bitcoin requer raw_tx_hex ou tx_id".into(),
            ));
        };

        let mut agreed = Vec::new();
        for endpoint in &self.config.endpoints {
            let Ok(tx_info) = json_rpc_call(
                &client,
                endpoint,
                "getrawtransaction",
                json!([&tx_id, true]),
            )
            .await
            else {
                continue;
            };
            let confirmations = tx_info
                .get("confirmations")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if confirmations < input.min_confirmations {
                continue;
            }
            let Some(blockhash) = tx_info.get("blockhash").and_then(Value::as_str) else {
                continue;
            };
            let Ok(header) =
                json_rpc_call(&client, endpoint, "getblockheader", json!([blockhash])).await
            else {
                continue;
            };
            let Some(height) = header.get("height").and_then(Value::as_u64) else {
                continue;
            };
            let Some(merkleroot) = header.get("merkleroot").and_then(Value::as_str) else {
                continue;
            };
            agreed.push((blockhash.to_string(), height, merkleroot.to_string()));
        }

        let (finalized_block_hash, finalized_block_height, state_root_or_proof_digest) =
            select_quorum(agreed, self.config.min_agreement)?;

        Ok(FinalizedObservation {
            tx_id,
            finalized_block_hash,
            finalized_block_height,
            state_root_or_proof_digest,
        })
    }
}

/// Parâmetros de ancoragem Ethereum / EVM.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthereumAnchorInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tx_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_slot: Option<String>,
}

/// Quórum RPC Ethereum / Anvil.
#[derive(Debug, Clone)]
pub struct EthereumRpcQuorum {
    pub config: RpcQuorumConfig,
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    let hex = raw.strip_prefix("0x").unwrap_or(raw);
    u64::from_str_radix(hex, 16).ok()
}

impl EthereumRpcQuorum {
    pub async fn broadcast_and_finalize(
        &self,
        input: &EthereumAnchorInput,
    ) -> Result<FinalizedObservation, GatewayError> {
        self.config.validate()?;
        let client = self.config.http_client()?;

        let tx_hash = if let Some(raw_tx) = &input.raw_tx_hex {
            let mut broadcast_id = None;
            for endpoint in &self.config.endpoints {
                if let Ok(res) =
                    json_rpc_call(&client, endpoint, "eth_sendRawTransaction", json!([raw_tx]))
                        .await
                {
                    if let Some(id) = res.as_str() {
                        broadcast_id = Some(id.to_string());
                        break;
                    }
                }
            }
            broadcast_id.ok_or_else(|| {
                GatewayError::RpcQuorum(
                    "nenhum endpoint Ethereum aceitou eth_sendRawTransaction".into(),
                )
            })?
        } else if let Some(existing) = &input.tx_hash {
            existing.clone()
        } else {
            return Err(GatewayError::InvalidRequest(
                "Ethereum requer raw_tx_hex ou tx_hash".into(),
            ));
        };

        let mut agreed = Vec::new();
        for endpoint in &self.config.endpoints {
            let Ok(receipt) = json_rpc_call(
                &client,
                endpoint,
                "eth_getTransactionReceipt",
                json!([&tx_hash]),
            )
            .await
            else {
                continue;
            };
            if receipt.is_null() {
                continue;
            }
            let status_ok = receipt
                .get("status")
                .and_then(Value::as_str)
                .and_then(parse_hex_u64)
                == Some(1);
            if !status_ok {
                continue;
            }
            let Some(block_num_hex) = receipt.get("blockNumber").and_then(Value::as_str) else {
                continue;
            };
            let Some(block_num) = parse_hex_u64(block_num_hex) else {
                continue;
            };
            let Some(block_hash) = receipt.get("blockHash").and_then(Value::as_str) else {
                continue;
            };

            let Ok(finalized_block) = json_rpc_call(
                &client,
                endpoint,
                "eth_getBlockByNumber",
                json!(["finalized", false]),
            )
            .await
            else {
                continue;
            };
            let Some(finalized_num) = finalized_block
                .get("number")
                .and_then(Value::as_str)
                .and_then(parse_hex_u64)
            else {
                continue;
            };
            if block_num > finalized_num {
                continue;
            }

            let Ok(tx_block) = json_rpc_call(
                &client,
                endpoint,
                "eth_getBlockByNumber",
                json!([block_num_hex, false]),
            )
            .await
            else {
                continue;
            };
            if tx_block.get("hash").and_then(Value::as_str) != Some(block_hash) {
                continue;
            }

            let proof_digest = if let (Some(addr), Some(slot)) =
                (&input.contract_address, &input.storage_slot)
            {
                let Ok(proof) = json_rpc_call(
                    &client,
                    endpoint,
                    "eth_getProof",
                    json!([addr, [slot], block_num_hex]),
                )
                .await
                else {
                    continue;
                };
                let Some(storage_hash) = proof.get("storageHash").and_then(Value::as_str) else {
                    continue;
                };
                storage_hash
                    .strip_prefix("0x")
                    .unwrap_or(storage_hash)
                    .to_string()
            } else {
                let Some(state_root) = tx_block.get("stateRoot").and_then(Value::as_str) else {
                    continue;
                };
                state_root
                    .strip_prefix("0x")
                    .unwrap_or(state_root)
                    .to_string()
            };

            agreed.push((block_hash.to_string(), block_num, proof_digest));
        }

        let (finalized_block_hash, finalized_block_height, state_root_or_proof_digest) =
            select_quorum(agreed, self.config.min_agreement)?;

        Ok(FinalizedObservation {
            tx_id: tx_hash,
            finalized_block_hash,
            finalized_block_height,
            state_root_or_proof_digest,
        })
    }
}

/// Parâmetros de ancoragem Solana (SPL Memo).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolanaAnchorInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tx_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Quórum RPC Solana (`mainnet-beta`, `testnet`, `devnet` ou `localnet`).
#[derive(Debug, Clone)]
pub struct SolanaRpcQuorum {
    pub config: RpcQuorumConfig,
}

impl SolanaRpcQuorum {
    pub async fn broadcast_and_finalize(
        &self,
        input: &SolanaAnchorInput,
    ) -> Result<FinalizedObservation, GatewayError> {
        self.config.validate()?;
        let client = self.config.http_client()?;

        let signature = if let Some(raw_tx) = &input.raw_tx_base64 {
            let mut broadcast_sig = None;
            for endpoint in &self.config.endpoints {
                if let Ok(res) = json_rpc_call(
                    &client,
                    endpoint,
                    "sendTransaction",
                    json!([raw_tx, {"encoding": "base64", "preflightCommitment": "finalized"}]),
                )
                .await
                {
                    if let Some(sig) = res.as_str() {
                        broadcast_sig = Some(sig.to_string());
                        break;
                    }
                }
            }
            broadcast_sig.ok_or_else(|| {
                GatewayError::RpcQuorum("nenhum endpoint Solana aceitou sendTransaction".into())
            })?
        } else if let Some(existing) = &input.signature {
            existing.clone()
        } else {
            return Err(GatewayError::InvalidRequest(
                "Solana requer raw_tx_base64 ou signature".into(),
            ));
        };

        let mut agreed = Vec::new();
        for endpoint in &self.config.endpoints {
            let Ok(status) = json_rpc_call(
                &client,
                endpoint,
                "getSignatureStatuses",
                json!([[&signature], {"searchTransactionHistory": true}]),
            )
            .await
            else {
                continue;
            };
            let Some(entry) = status.pointer("/value/0") else {
                continue;
            };
            if entry.is_null() {
                continue;
            }
            if !entry.get("err").is_none_or(Value::is_null) {
                continue;
            }
            if entry.get("confirmationStatus").and_then(Value::as_str) != Some("finalized") {
                continue;
            }
            let Ok(tx) = json_rpc_call(
                &client,
                endpoint,
                "getTransaction",
                json!([
                    &signature,
                    {"encoding": "json", "commitment": "finalized", "maxSupportedTransactionVersion": 0}
                ]),
            )
            .await
            else {
                continue;
            };
            if tx.is_null() || !tx.pointer("/meta/err").is_none_or(Value::is_null) {
                continue;
            }
            let Some(slot) = tx.get("slot").and_then(Value::as_u64) else {
                continue;
            };
            let Some(blockhash) = tx
                .pointer("/transaction/message/recentBlockhash")
                .and_then(Value::as_str)
            else {
                continue;
            };
            let receipt_digest = hex::encode(
                blake3::hash(
                    format!("AKG:SOL:RECEIPT:v1\0{signature}:{slot}:{blockhash}").as_bytes(),
                )
                .as_bytes(),
            );
            agreed.push((blockhash.to_string(), slot, receipt_digest));
        }

        let (finalized_block_hash, finalized_block_height, state_root_or_proof_digest) =
            select_quorum(agreed, self.config.min_agreement)?;

        Ok(FinalizedObservation {
            tx_id: signature,
            finalized_block_hash,
            finalized_block_height,
            state_root_or_proof_digest,
        })
    }
}
