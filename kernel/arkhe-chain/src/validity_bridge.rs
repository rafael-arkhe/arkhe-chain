use serde_json::{json, Value};

use crate::ethereum::post_json_authenticated;
use crate::proof_verification::{check_shape, Groth16Verifier};
use crate::{btc_op_return, check_btc_op_return, ChainError};

/// Variável de ambiente padrão para o token Bearer do `arkhe-anchor-gateway` na liquidação.
pub const SETTLEMENT_GATEWAY_TOKEN_ENV: &str = "ARKHE_SETTLEMENT_GATEWAY_TOKEN";

/// Configuração do adaptador HTTP/HTTPS autenticado para liquidação via `arkhe-anchor-gateway`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySettlementConfig {
    pub endpoint: String,
    pub bearer_token: String,
}

/// Configuração completa do pipeline de liquidação EVM em um nó validador.
///
/// Mantém as chaves privadas EVM e a atestação TEE isoladas no `arkhe-anchor-gateway`;
/// o nó realiza apenas `eth_call` somente leitura no verificador Groth16 e encaminha a
/// liquidação autenticada ao gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementConfig {
    pub bridge_address: [u8; 20],
    pub verifier_address: [u8; 20],
    pub verifier_rpc_url: String,
    pub gateway: GatewaySettlementConfig,
}

/// Adaptador [`SettlementRpc`] que encaminha requisições de liquidação ao
/// `arkhe-anchor-gateway` via HTTP/HTTPS autenticado com token Bearer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySettlementRpc {
    config: GatewaySettlementConfig,
}

impl GatewaySettlementRpc {
    /// Cria um novo adaptador de liquidação autenticado apontando para o gateway configurado.
    pub fn new(config: GatewaySettlementConfig) -> Self {
        Self { config }
    }

    /// Retorna a configuração do adaptador.
    pub fn config(&self) -> &GatewaySettlementConfig {
        &self.config
    }

    /// Valida localmente o token Bearer antes de abrir qualquer conexão de rede.
    pub fn validate_bearer_token(token: &str) -> Result<(), ChainError> {
        if token.is_empty()
            || token.trim().is_empty()
            || token.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        {
            return Err(ChainError::GatewayAuth);
        }
        Ok(())
    }

    /// Serializa o payload JSON canônico de [`SettleRequest`] para o `arkhe-anchor-gateway`.
    pub fn build_payload(request: &SettleRequest<'_>) -> Value {
        json!({
            "bridge": format!("0x{}", hex::encode(request.bridge)),
            "block_number": request.block_number,
            "state_root": format!("0x{}", hex::encode(request.state_root)),
            "seal": format!("0x{}", hex::encode(request.seal)),
        })
    }

    /// Interpreta a resposta JSON do `arkhe-anchor-gateway` em [`RpcOutcome`].
    ///
    /// - Reversões mapeiam para `Ok(RpcOutcome::Reverted(ChainError::ProofRejected))`.
    /// - `tx_hash` zerado ou malformado falha fechado com `Err(ChainError::RpcUnavailable)`.
    pub fn parse_response(raw: &str) -> Result<RpcOutcome, ChainError> {
        let value: Value = serde_json::from_str(raw).map_err(|_| ChainError::RpcUnavailable)?;
        let status = value.get("status").and_then(Value::as_str);
        let reverted_flag = value
            .get("reverted")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_revert_reason = value
            .get("revert_reason")
            .and_then(Value::as_str)
            .is_some_and(|reason| !reason.trim().is_empty());

        if matches!(status, Some("reverted")) || reverted_flag || has_revert_reason {
            return Ok(RpcOutcome::Reverted(ChainError::ProofRejected));
        }

        if let Some(status_value) = status {
            if status_value != "mined" {
                return Err(ChainError::RpcUnavailable);
            }
        }

        let tx_hash_str = value
            .get("tx_hash")
            .and_then(Value::as_str)
            .ok_or(ChainError::RpcUnavailable)?;
        let stripped = tx_hash_str
            .strip_prefix("0x")
            .or_else(|| tx_hash_str.strip_prefix("0X"))
            .unwrap_or(tx_hash_str);
        let decoded = hex::decode(stripped).map_err(|_| ChainError::RpcUnavailable)?;
        let tx_hash: [u8; 32] = decoded.try_into().map_err(|_| ChainError::RpcUnavailable)?;
        if tx_hash == [0u8; 32] {
            return Err(ChainError::RpcUnavailable);
        }
        Ok(RpcOutcome::Mined { tx_hash })
    }
}

impl SettlementRpc for GatewaySettlementRpc {
    fn settle(&self, request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
        Self::validate_bearer_token(&self.config.bearer_token)?;
        let payload = Self::build_payload(request);
        let raw = post_json_authenticated(
            &self.config.endpoint,
            &payload.to_string(),
            Some(self.config.bearer_token.as_str()),
        )
        .map_err(|err| match err {
            ChainError::RpcAuth => ChainError::GatewayAuth,
            other => other,
        })?;
        Self::parse_response(&raw)
    }
}

/// Bridge address on an EVM chain. `None` and the zero address are absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidityBridge {
    pub evm_bridge_address: Option<[u8; 20]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettleRequest<'a> {
    pub bridge: [u8; 20],
    pub block_number: u64,
    pub state_root: [u8; 32],
    pub seal: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcOutcome {
    Reverted(ChainError),
    /// Hash taken from a node receipt. This crate does not derive it.
    Mined {
        tx_hash: [u8; 32],
    },
}

pub trait SettlementRpc {
    fn settle(&self, request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError>;
}

#[cfg(any(test, feature = "test-stubs"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct AbsentRpc;

#[cfg(any(test, feature = "test-stubs"))]
impl SettlementRpc for AbsentRpc {
    fn settle(&self, _request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
        Err(ChainError::RpcAbsent)
    }
}

impl ValidityBridge {
    pub fn submit_validity_proof<V: Groth16Verifier, R: SettlementRpc>(
        &self,
        block_number: u64,
        state_root: &[u8; 32],
        selector: [u8; 4],
        seal: &[u8],
        verifier: &V,
        rpc: &R,
    ) -> Result<[u8; 32], ChainError> {
        let bridge = self
            .evm_bridge_address
            .filter(|addr| *addr != [0u8; 20])
            .ok_or(ChainError::VerifierAbsent)?;
        if block_number == 0 || *state_root == [0u8; 32] || seal.iter().all(|byte| *byte == 0) {
            return Err(ChainError::ProofRejected);
        }
        let anchor = check_btc_op_return(&btc_op_return(state_root), state_root)?;
        match verifier.verify(selector, seal, &anchor)? {
            false => return Err(ChainError::ProofRejected),
            true => check_shape(selector, seal, &anchor)?,
        }
        match rpc.settle(&SettleRequest {
            bridge,
            block_number,
            state_root: *state_root,
            seal,
        })? {
            RpcOutcome::Reverted(error) => Err(error),
            RpcOutcome::Mined { tx_hash } if tx_hash == [0u8; 32] => {
                Err(ChainError::RpcUnavailable)
            }
            RpcOutcome::Mined { tx_hash } => Ok(tx_hash),
        }
    }
}
