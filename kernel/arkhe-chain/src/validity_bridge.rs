use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use serde_json::{json, Value};

use crate::ethereum::{
    encode_rlp_bytes, encode_rlp_list, keccak256, post_json_authenticated, RpcAuth,
};
use crate::proof_verification::{check_shape, Groth16Verifier, SEAL_LEN};
use crate::{btc_op_return, check_btc_op_return, ChainError};

/// Assinatura ABI canônica de `ArkheValidityBridge.settleBlockWithProof`.
const SETTLE_BLOCK_WITH_PROOF_SIGNATURE: &[u8] =
    b"settleBlockWithProof(uint256,bytes32,bytes32,uint256[2],uint256[2][2],uint256[2],uint256[2],bytes)";

/// Rótulo canônico do esquema de prova padrão em `contracts/ArkheValidityBridge.sol`.
const PROOF_SCHEME_BN254_GROTH16_TEE_V1_LABEL: &[u8] = b"PROOF_SCHEME_BN254_GROTH16_TEE_V1";

/// Tempo limite padrão para requisições JSON-RPC de liquidação EVM.
pub const DEFAULT_SETTLEMENT_TIMEOUT: Duration = Duration::from_secs(10);
/// Tamanho máximo aceito para o corpo de resposta JSON-RPC de liquidação EVM (`2 MiB`).
pub const MAX_SETTLEMENT_RESPONSE_BYTES: usize = crate::ethereum::MAX_RPC_RESPONSE_BYTES;
/// Intervalo padrão entre consultas `eth_getTransactionReceipt`.
pub const DEFAULT_SETTLEMENT_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Número máximo padrão de tentativas de polling de recibo antes de `RpcTimeout`.
pub const DEFAULT_SETTLEMENT_MAX_POLL_ATTEMPTS: usize = 40;

/// Variável de ambiente protegida opcional contendo uma transação EVM pré-assinada em hex.
pub const SETTLEMENT_SIGNED_TX_ENV: &str = "ARKHE_SETTLEMENT_SIGNED_TX_HEX";

/// Retorna o identificador `keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1")` canônico.
pub fn proof_scheme_bn254_groth16_tee_v1() -> [u8; 32] {
    keccak256(PROOF_SCHEME_BN254_GROTH16_TEE_V1_LABEL)
}

/// Interface de assinatura externa (HSM/KMS/relayer) para produzir bytes brutos de transação
/// EVM assinada (`eth_sendRawTransaction`) sem armazenar chaves privadas em argumentos CLI ou genesis.
pub trait SettlementTxSigner: Send + Sync {
    fn sign_settlement_tx(&self, bridge: [u8; 20], calldata: &[u8]) -> Result<Vec<u8>, ChainError>;
}

/// Configuração de liquidação EVM para [`crate::ArkheNode`] e [`HttpSettlementRpc`].
#[derive(Clone)]
pub struct SettlementBridgeConfig {
    pub bridge_address: [u8; 20],
    pub verifier_address: [u8; 20],
    pub rpc_url: String,
    pub auth: Option<RpcAuth>,
    pub timeout: Duration,
    pub poll_interval: Duration,
    pub max_poll_attempts: usize,
    pub proof_scheme_id: [u8; 32],
    pub tee_attestation: Vec<u8>,
    pub signer: Option<Arc<dyn SettlementTxSigner>>,
}

impl fmt::Debug for SettlementBridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettlementBridgeConfig")
            .field(
                "bridge_address",
                &format!("0x{}", hex::encode(self.bridge_address)),
            )
            .field(
                "verifier_address",
                &format!("0x{}", hex::encode(self.verifier_address)),
            )
            .field("rpc_url", &self.rpc_url)
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .field("timeout", &self.timeout)
            .field("poll_interval", &self.poll_interval)
            .field("max_poll_attempts", &self.max_poll_attempts)
            .field(
                "proof_scheme_id",
                &format!("0x{}", hex::encode(self.proof_scheme_id)),
            )
            .field("tee_attestation_len", &self.tee_attestation.len())
            .field("has_signer", &self.signer.is_some())
            .finish()
    }
}

impl SettlementBridgeConfig {
    /// Cria uma configuração de ponte de liquidação com parâmetros padrão fail-closed.
    pub fn new(
        bridge_address: [u8; 20],
        verifier_address: [u8; 20],
        rpc_url: impl Into<String>,
    ) -> Self {
        Self {
            bridge_address,
            verifier_address,
            rpc_url: rpc_url.into(),
            auth: None,
            timeout: DEFAULT_SETTLEMENT_TIMEOUT,
            poll_interval: DEFAULT_SETTLEMENT_POLL_INTERVAL,
            max_poll_attempts: DEFAULT_SETTLEMENT_MAX_POLL_ATTEMPTS,
            proof_scheme_id: proof_scheme_bn254_groth16_tee_v1(),
            tee_attestation: Vec::new(),
            signer: None,
        }
    }

    pub fn with_auth(mut self, auth: Option<RpcAuth>) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.auth = Some(RpcAuth::Bearer(token.into()));
        self
    }

    pub fn with_api_key(mut self, header: impl Into<String>, value: impl Into<String>) -> Self {
        self.auth = Some(RpcAuth::ApiKey {
            header: header.into(),
            value: value.into(),
        });
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    pub fn with_max_poll_attempts(mut self, max_poll_attempts: usize) -> Self {
        self.max_poll_attempts = max_poll_attempts.max(1);
        self
    }

    pub fn with_proof_scheme_id(mut self, proof_scheme_id: [u8; 32]) -> Self {
        self.proof_scheme_id = proof_scheme_id;
        self
    }

    pub fn with_tee_attestation(mut self, tee_attestation: Vec<u8>) -> Self {
        self.tee_attestation = tee_attestation;
        self
    }

    pub fn with_signer(mut self, signer: Arc<dyn SettlementTxSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Valida endereços, URL e cabeçalhos de autenticação antes de qualquer chamada de rede.
    pub fn validate(&self) -> Result<(), ChainError> {
        if self.bridge_address == [0u8; 20] || self.verifier_address == [0u8; 20] {
            return Err(ChainError::VerifierAbsent);
        }
        let url = self.rpc_url.trim();
        if url.is_empty() {
            return Err(ChainError::RpcAbsent);
        }
        crate::ethereum::validate_rpc_endpoint_url(url)?;
        if let Some(auth) = &self.auth {
            auth.validate()?;
        }
        Ok(())
    }
}

/// Cliente HTTP/HTTPS JSON-RPC EVM para liquidação em `contracts/ArkheValidityBridge.sol`.
///
/// Codifica chamadas ABI para `settleBlockWithProof`, envia via `eth_sendRawTransaction`
/// usando `reqwest` e [`RpcAuth`], e consulta `eth_getTransactionReceipt` até mineração
/// ou reversão. Nunca deriva hashes de recibo localmente.
#[derive(Clone, Debug)]
pub struct HttpSettlementRpc {
    config: SettlementBridgeConfig,
}

impl HttpSettlementRpc {
    /// Cria um cliente de liquidação a partir de [`SettlementBridgeConfig`].
    pub fn new(config: SettlementBridgeConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &SettlementBridgeConfig {
        &self.config
    }

    /// Retorna o seletor ABI de 4 bytes de `ArkheValidityBridge.settleBlockWithProof`.
    pub fn settle_block_with_proof_selector() -> [u8; 4] {
        let hash = keccak256(SETTLE_BLOCK_WITH_PROOF_SIGNATURE);
        [hash[0], hash[1], hash[2], hash[3]]
    }

    /// Codifica o calldata ABI canônico de `ArkheValidityBridge.settleBlockWithProof`.
    ///
    /// Layout compatível com `contracts/ArkheValidityBridge.sol`:
    /// - `blockNumber` (`uint256`), `stateRoot` (`bytes32`), `proofSchemeId` (`bytes32`)
    /// - `a` (`uint256[2]`), `b` (`uint256[2][2]`), `c` (`uint256[2]`) extraídos de `seal[4..260]`
    /// - `input[0] = uint256(stateRoot) % SNARK_SCALAR_FIELD`, `input[1] = blockNumber`
    /// - `teeAttestation` (`bytes`, offset dinâmico `0x1c0`)
    pub fn encode_settle_block_with_proof_calldata(
        block_number: u64,
        state_root: &[u8; 32],
        proof_scheme_id: &[u8; 32],
        seal: &[u8],
        tee_attestation: &[u8],
    ) -> Result<Vec<u8>, ChainError> {
        if seal.len() != SEAL_LEN {
            return Err(ChainError::InvalidSealLength {
                expected: SEAL_LEN,
                got: seal.len(),
            });
        }
        if block_number == 0 || *state_root == [0u8; 32] {
            return Err(ChainError::ProofRejected);
        }

        let padded_tee_len = tee_attestation.len().div_ceil(32) * 32;
        let mut calldata = Vec::with_capacity(4 + 14 * 32 + 32 + padded_tee_len);
        calldata.extend_from_slice(&Self::settle_block_with_proof_selector());

        // Word 0: blockNumber (uint256)
        calldata.extend_from_slice(&u64_to_abi_word(block_number));
        // Word 1: stateRoot (bytes32)
        calldata.extend_from_slice(state_root);
        // Word 2: proofSchemeId (bytes32)
        calldata.extend_from_slice(proof_scheme_id);
        // Words 3..11: a[2], b[2][2], c[2] (8 words = 256 bytes from seal[4..260])
        calldata.extend_from_slice(&seal[4..SEAL_LEN]);
        // Word 11: input[0] = uint256(stateRoot) % SNARK_SCALAR_FIELD
        let root_field = Fr::from_be_bytes_mod_order(state_root)
            .into_bigint()
            .to_bytes_be();
        let mut input0 = [0u8; 32];
        let start = 32usize.saturating_sub(root_field.len());
        input0[start..].copy_from_slice(&root_field);
        calldata.extend_from_slice(&input0);
        // Word 12: input[1] = blockNumber
        calldata.extend_from_slice(&u64_to_abi_word(block_number));
        // Word 13: dynamic offset for `bytes teeAttestation` (14 head words = 448 = 0x1c0)
        calldata.extend_from_slice(&u64_to_abi_word(14 * 32));

        // Dynamic tail: length (uint256) + right-padded bytes
        calldata.extend_from_slice(&u64_to_abi_word(tee_attestation.len() as u64));
        calldata.extend_from_slice(tee_attestation);
        if padded_tee_len > tee_attestation.len() {
            calldata.resize(
                calldata.len() + (padded_tee_len - tee_attestation.len()),
                0u8,
            );
        }

        Ok(calldata)
    }

    /// Analisa um hash de transação EVM de 32 bytes em hex (`0x...`), rejeitando hashes zerados.
    pub fn parse_tx_hash_hex(hex_str: &str) -> Result<[u8; 32], ChainError> {
        let stripped = hex_str
            .strip_prefix("0x")
            .or_else(|| hex_str.strip_prefix("0X"))
            .ok_or(ChainError::RpcUnavailable)?;
        let raw = hex::decode(stripped).map_err(|_| ChainError::RpcUnavailable)?;
        if raw.len() != 32 {
            return Err(ChainError::RpcUnavailable);
        }
        let mut tx_hash = [0u8; 32];
        tx_hash.copy_from_slice(&raw);
        if tx_hash == [0u8; 32] {
            return Err(ChainError::RpcUnavailable);
        }
        Ok(tx_hash)
    }

    /// Mapeia um objeto `"error"` JSON-RPC para reversão ou erro de transporte/autenticação.
    pub fn map_jsonrpc_error(error_obj: &Value) -> Result<RpcOutcome, ChainError> {
        let code = error_obj.get("code").and_then(Value::as_i64);
        let message = error_obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let has_revert_data = error_obj
            .get("data")
            .and_then(Value::as_str)
            .is_some_and(|d| d.starts_with("0x") && d.len() > 2);

        if code == Some(3)
            || has_revert_data
            || message.contains("revert")
            || message.contains("execution reverted")
            || message.contains("invalidvalidityproof")
            || message.contains("proof")
        {
            return Ok(RpcOutcome::Reverted(ChainError::ProofRejected));
        }
        if message.contains("unauthorized")
            || message.contains("forbidden")
            || message.contains("auth")
        {
            return Err(ChainError::RpcAuth);
        }
        if message.contains("timeout") || message.contains("timed out") {
            return Err(ChainError::RpcTimeout);
        }
        Err(ChainError::RpcUnavailable)
    }

    /// Analisa o campo `"result"` de `eth_getTransactionReceipt`.
    /// Retorna `Ok(None)` quando o recibo ainda é `null` (pendente).
    pub fn parse_receipt_outcome(
        result: &Value,
        submitted_tx_hash: [u8; 32],
    ) -> Result<Option<RpcOutcome>, ChainError> {
        if result.is_null() {
            return Ok(None);
        }
        let Some(obj) = result.as_object() else {
            return Err(ChainError::RpcUnavailable);
        };
        let status = match obj.get("status") {
            Some(Value::String(s)) => parse_hex_u64_status(s)?,
            Some(Value::Number(n)) => n.as_u64().ok_or(ChainError::RpcUnavailable)?,
            _ => return Err(ChainError::RpcUnavailable),
        };
        match status {
            0 => Ok(Some(RpcOutcome::Reverted(ChainError::ProofRejected))),
            1 => {
                let tx_hash = match obj.get("transactionHash").and_then(Value::as_str) {
                    Some(hash_hex) => Self::parse_tx_hash_hex(hash_hex)?,
                    None => {
                        if submitted_tx_hash == [0u8; 32] {
                            return Err(ChainError::RpcUnavailable);
                        }
                        submitted_tx_hash
                    }
                };
                Ok(Some(RpcOutcome::Mined { tx_hash }))
            }
            _ => Err(ChainError::RpcUnavailable),
        }
    }

    fn build_raw_tx(&self, bridge: [u8; 20], calldata: &[u8]) -> Result<Vec<u8>, ChainError> {
        if let Some(signer) = &self.config.signer {
            let signed = signer.sign_settlement_tx(bridge, calldata)?;
            if signed.is_empty() {
                return Err(ChainError::RpcUnavailable);
            }
            return Ok(signed);
        }
        if let Ok(raw_hex) = std::env::var(SETTLEMENT_SIGNED_TX_ENV) {
            let trimmed = raw_hex.trim();
            if !trimmed.is_empty() {
                let stripped = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                    .unwrap_or(trimmed);
                let decoded = hex::decode(stripped).map_err(|_| ChainError::RpcAuth)?;
                if decoded.is_empty() {
                    return Err(ChainError::RpcAuth);
                }
                return Ok(decoded);
            }
        }
        // Envelope RLP canônico (to, data) para relayers custodiais ou testes JSON-RPC sem chave privada local.
        let items = vec![
            encode_rlp_bytes(&[]),
            encode_rlp_bytes(&[]),
            encode_rlp_bytes(&[]),
            encode_rlp_bytes(&bridge),
            encode_rlp_bytes(&[]),
            encode_rlp_bytes(calldata),
        ];
        Ok(encode_rlp_list(&items))
    }

    fn execute_settlement(&self, raw_tx: &[u8]) -> Result<RpcOutcome, ChainError> {
        let parsed_url = crate::ethereum::validate_rpc_endpoint_url(&self.config.rpc_url)?;
        let rpc_url = parsed_url.to_string();
        let auth = self.config.auth.clone();
        let timeout = self.config.timeout;
        let poll_interval = self.config.poll_interval;
        let max_poll_attempts = self.config.max_poll_attempts.max(1);
        let raw_tx_hex = format!("0x{}", hex::encode(raw_tx));
        let w3c_headers = arkhe_telemetry::current_w3c_headers();

        let run_future = move || -> Result<RpcOutcome, ChainError> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| ChainError::RpcUnavailable)?;
            rt.block_on(async move {
                let client = crate::ethereum::build_hardened_rpc_client(timeout, None)?;

                let send_payload = json!({
                    "jsonrpc": "2.0",
                    "id": 1u64,
                    "method": "eth_sendRawTransaction",
                    "params": [raw_tx_hex]
                });
                let send_body = post_jsonrpc(
                    &client,
                    &rpc_url,
                    auth.as_ref(),
                    &w3c_headers,
                    &send_payload,
                )
                .await?;
                if let Some(error_obj) = send_body.get("error").filter(|v| !v.is_null()) {
                    return Self::map_jsonrpc_error(error_obj);
                }
                let tx_hash_str = send_body
                    .get("result")
                    .and_then(Value::as_str)
                    .ok_or(ChainError::RpcUnavailable)?;
                let tx_hash = Self::parse_tx_hash_hex(tx_hash_str)?;
                let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));

                for attempt in 0..max_poll_attempts {
                    let receipt_payload = json!({
                        "jsonrpc": "2.0",
                        "id": (attempt as u64) + 2,
                        "method": "eth_getTransactionReceipt",
                        "params": [&tx_hash_hex]
                    });
                    let receipt_body = post_jsonrpc(
                        &client,
                        &rpc_url,
                        auth.as_ref(),
                        &w3c_headers,
                        &receipt_payload,
                    )
                    .await?;
                    if let Some(error_obj) = receipt_body.get("error").filter(|v| !v.is_null()) {
                        return Self::map_jsonrpc_error(error_obj);
                    }
                    let result = receipt_body
                        .get("result")
                        .ok_or(ChainError::RpcUnavailable)?;
                    if let Some(outcome) = Self::parse_receipt_outcome(result, tx_hash)? {
                        return Ok(outcome);
                    }
                    if attempt + 1 < max_poll_attempts && !poll_interval.is_zero() {
                        tokio::time::sleep(poll_interval).await;
                    }
                }
                Err(ChainError::RpcTimeout)
            })
        };

        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::spawn(run_future)
                .join()
                .map_err(|_| ChainError::RpcUnavailable)?
        } else {
            run_future()
        }
    }
}

impl SettlementRpc for HttpSettlementRpc {
    fn settle(&self, request: &SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
        if request.bridge == [0u8; 20] {
            return Err(ChainError::VerifierAbsent);
        }
        if self.config.rpc_url.trim().is_empty() {
            return Err(ChainError::RpcAbsent);
        }
        crate::ethereum::validate_rpc_endpoint_url(&self.config.rpc_url)?;
        if let Some(auth) = &self.config.auth {
            auth.validate()?;
        }
        if request.seal.len() != SEAL_LEN {
            return Err(ChainError::InvalidSealLength {
                expected: SEAL_LEN,
                got: request.seal.len(),
            });
        }
        let selector: [u8; 4] = request.seal[..4]
            .try_into()
            .map_err(|_| ChainError::InvalidSelector)?;
        let anchor = btc_op_return(&request.state_root);
        check_shape(selector, request.seal, &anchor)?;

        let calldata = Self::encode_settle_block_with_proof_calldata(
            request.block_number,
            &request.state_root,
            &self.config.proof_scheme_id,
            request.seal,
            &self.config.tee_attestation,
        )?;
        let raw_tx = self.build_raw_tx(request.bridge, &calldata)?;
        self.execute_settlement(&raw_tx)
    }
}

async fn post_jsonrpc(
    client: &reqwest::Client,
    rpc_url: &str,
    auth: Option<&RpcAuth>,
    w3c_headers: &[(&'static str, String)],
    payload: &Value,
) -> Result<Value, ChainError> {
    let mut req = client.post(rpc_url).json(payload);
    if let Some(auth) = auth {
        req = auth.apply_reqwest(req)?;
    }
    req = crate::ethereum::apply_captured_w3c_trace_headers_to_reqwest(req, w3c_headers);
    let response = req.send().await.map_err(|err| {
        if err.is_timeout() {
            ChainError::RpcTimeout
        } else {
            ChainError::RpcUnavailable
        }
    })?;
    if matches!(
        response.status(),
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
    ) {
        return Err(ChainError::RpcAuth);
    }
    if response.status().is_redirection() {
        return Err(ChainError::RpcUnavailable);
    }
    if !response.status().is_success() {
        return Err(ChainError::RpcUnavailable);
    }
    crate::ethereum::read_bounded_json(response, MAX_SETTLEMENT_RESPONSE_BYTES).await
}

fn u64_to_abi_word(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&value.to_be_bytes());
    word
}

fn parse_hex_u64_status(hex_str: &str) -> Result<u64, ChainError> {
    let stripped = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .ok_or(ChainError::RpcUnavailable)?;
    if stripped.is_empty() {
        return Err(ChainError::RpcUnavailable);
    }
    u64::from_str_radix(stripped, 16).map_err(|_| ChainError::RpcUnavailable)
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proof_verification::PHASE0_SELECTOR;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn sample_seal() -> Vec<u8> {
        let mut seal = vec![0xabu8; SEAL_LEN];
        seal[..4].copy_from_slice(&PHASE0_SELECTOR);
        seal
    }

    fn sample_request(seal: &[u8]) -> SettleRequest<'_> {
        SettleRequest {
            bridge: [0x22; 20],
            block_number: 7,
            state_root: [0x44; 32],
            seal,
        }
    }

    #[test]
    fn http_settlement_rpc_rejects_unsafe_urls_redirects_and_oversized_bodies() {
        let seal = sample_seal();
        let req = sample_request(&seal);

        // 1. Rejeita URLs inseguras (http:// remoto, user:pass@, 169.254.169.254, fe80::/10, ftp://).
        for bad_url in [
            "http://rpc.example.com",
            "https://user:pass@rpc.example.com",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "http://[fe80::1]:8545",
            "http://[::ffff:169.254.169.254]:8545",
            "ftp://127.0.0.1:8545",
        ] {
            let cfg = SettlementBridgeConfig::new([0x22; 20], [0x33; 20], bad_url)
                .with_timeout(Duration::from_millis(200));
            assert_eq!(
                cfg.validate(),
                Err(ChainError::RpcUnavailable),
                "SettlementBridgeConfig::validate deve rejeitar URL insegura: {bad_url}"
            );
            let rpc = HttpSettlementRpc::new(cfg);
            assert_eq!(
                rpc.settle(&req).unwrap_err(),
                ChainError::RpcUnavailable,
                "HttpSettlementRpc deve rejeitar URL insegura: {bad_url}"
            );
        }

        // 2. Rejeita user:pass@ apontando para loopback antes de abrir conexão.
        let userinfo_listener = TcpListener::bind("127.0.0.1:0").expect("bind userinfo");
        let userinfo_addr = userinfo_listener.local_addr().expect("userinfo addr");
        userinfo_listener
            .set_nonblocking(true)
            .expect("nonblocking");
        let rpc_userinfo = HttpSettlementRpc::new(SettlementBridgeConfig::new(
            [0x22; 20],
            [0x33; 20],
            format!("http://user:pass@{userinfo_addr}"),
        ));
        assert_eq!(
            rpc_userinfo.settle(&req).unwrap_err(),
            ChainError::RpcUnavailable
        );
        assert!(
            userinfo_listener.accept().is_err(),
            "URL com user:pass@ não pode enviar requisição HTTP"
        );

        // 3. Rejeita redirect 302 sem seguir nem vazar Authorization ou ApiKey.
        for auth in [
            RpcAuth::Bearer("token-settlement".to_string()),
            RpcAuth::ApiKey {
                header: "X-API-Key".to_string(),
                value: "apikey-settlement".to_string(),
            },
        ] {
            let evil_listener = TcpListener::bind("127.0.0.1:0").expect("bind evil");
            let evil_addr = evil_listener.local_addr().expect("evil addr");
            evil_listener.set_nonblocking(true).expect("nonblocking");
            let evil_hits = Arc::new(AtomicUsize::new(0));
            let evil_hits_bg = Arc::clone(&evil_hits);

            let redir_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect");
            let redir_addr = redir_listener.local_addr().expect("redirect addr");
            let redir_handle = std::thread::spawn(move || {
                if let Ok((mut stream, _)) = redir_listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            });

            let rpc_redir = HttpSettlementRpc::new(
                SettlementBridgeConfig::new([0x22; 20], [0x33; 20], format!("http://{redir_addr}"))
                    .with_auth(Some(auth))
                    .with_timeout(Duration::from_secs(2)),
            );
            assert_eq!(
                rpc_redir.settle(&req).unwrap_err(),
                ChainError::RpcUnavailable
            );
            redir_handle.join().expect("join redirect");
            if evil_listener.accept().is_ok() {
                evil_hits_bg.fetch_add(1, Ordering::SeqCst);
            }
            assert_eq!(
                evil_hits.load(Ordering::SeqCst),
                0,
                "redirect 302 não pode ser seguido nem vazar credenciais"
            );
        }

        // 4. Rejeita payload > 2 MiB sem alocar resposta ilimitada.
        let big_listener = TcpListener::bind("127.0.0.1:0").expect("bind big");
        let big_addr = big_listener.local_addr().expect("big addr");
        let tx_hash_hex = format!("0x{}", hex::encode([0x99u8; 32]));
        let valid_send_resp = json!({"jsonrpc": "2.0", "id": 1, "result": tx_hash_hex}).to_string();
        let big_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = big_listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let head =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(head.as_bytes());
                let chunk = vec![b' '; 64 * 1024];
                let mut remaining = MAX_SETTLEMENT_RESPONSE_BYTES + 64;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if stream.write_all(&chunk[..n]).is_err() {
                        break;
                    }
                    remaining -= n;
                }
                let _ = stream.write_all(valid_send_resp.as_bytes());
                let _ = stream.flush();
            }
        });
        let rpc_big = HttpSettlementRpc::new(
            SettlementBridgeConfig::new([0x22; 20], [0x33; 20], format!("http://{big_addr}"))
                .with_timeout(Duration::from_secs(2)),
        );
        assert_eq!(
            rpc_big.settle(&req).unwrap_err(),
            ChainError::RpcUnavailable,
            "resposta acima de MAX_SETTLEMENT_RESPONSE_BYTES deve falhar fechado"
        );
        let _ = big_handle.join();
    }

    fn extract_header_value(raw_http_request: &str, header_name: &str) -> Option<String> {
        let head = raw_http_request.split("\r\n\r\n").next().unwrap_or("");
        for line in head.lines().skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case(header_name) {
                    return Some(value.trim().to_string());
                }
            }
        }
        None
    }

    fn read_http_request_head(stream: &mut std::net::TcpStream) -> String {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        while let Ok(n) = stream.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if buf.len() >= 16 * 1024 {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn kernel_http_clients_propagate_w3c_traceparent_headers() {
        use crate::proof_verification::{
            EvmStaticCallGroth16Verifier, Groth16Verifier, PHASE0_SELECTOR,
        };
        use crate::rekor_witness::{HttpRekorSubmitter, DEFAULT_REKOR_ORIGIN};
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use opentelemetry_sdk::trace::SdkTracerProvider;
        use std::collections::HashMap;
        use std::sync::Mutex;
        use tracing::instrument::WithSubscriber;
        use tracing::Instrument;
        use tracing_subscriber::layer::SubscriberExt;

        opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
        let provider = SdkTracerProvider::builder().build();
        let subscriber = tracing_subscriber::registry().with(
            tracing_opentelemetry::layer()
                .with_tracer(provider.tracer("kernel-arkhe-chain-w3c-test")),
        );

        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let expected_traceparent_prefix = format!("00-{expected_trace_id}-");
        let expected_tracestate = "arkhe=kernel-http-clients";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());

        // 1. Servidor local para HttpSettlementRpc (eth_sendRawTransaction + eth_getTransactionReceipt).
        let settlement_listener = TcpListener::bind("127.0.0.1:0").expect("bind settlement");
        let settlement_addr = settlement_listener.local_addr().expect("settlement addr");
        let settlement_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let settlement_requests_bg = Arc::clone(&settlement_requests);
        let tx_hash_hex = format!("0x{}", hex::encode([0x99u8; 32]));
        let settlement_handle = std::thread::spawn(move || {
            for idx in 0..2 {
                if let Ok((mut stream, _)) = settlement_listener.accept() {
                    let raw = read_http_request_head(&mut stream);
                    settlement_requests_bg.lock().unwrap().push(raw);
                    let body = if idx == 0 {
                        json!({"jsonrpc": "2.0", "id": 1, "result": tx_hash_hex}).to_string()
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": 2,
                            "result": {
                                "status": "0x1",
                                "transactionHash": tx_hash_hex
                            }
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        // 2. Servidor local para HttpRekorSubmitter (POST -> 409 Conflict + GET same-origin).
        let rekor_listener = TcpListener::bind("127.0.0.1:0").expect("bind rekor");
        let rekor_addr = rekor_listener.local_addr().expect("rekor addr");
        let rekor_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let rekor_requests_bg = Arc::clone(&rekor_requests);
        let rekor_handle = std::thread::spawn(move || {
            for idx in 0..2 {
                if let Ok((mut stream, _)) = rekor_listener.accept() {
                    let raw = read_http_request_head(&mut stream);
                    rekor_requests_bg.lock().unwrap().push(raw);
                    let resp = if idx == 0 {
                        "HTTP/1.1 409 Conflict\r\nLocation: /api/v1/log/entries/test-entry\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                            .to_string()
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        // 3. Servidor local para EvmStaticCallGroth16Verifier::execute_eth_call (chamado dentro do Tokio runtime).
        let verifier_listener = TcpListener::bind("127.0.0.1:0").expect("bind verifier");
        let verifier_addr = verifier_listener.local_addr().expect("verifier addr");
        let verifier_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let verifier_requests_bg = Arc::clone(&verifier_requests);
        let verifier_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = verifier_listener.accept() {
                let raw = read_http_request_head(&mut stream);
                verifier_requests_bg.lock().unwrap().push(raw);
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": format!("0x{:0>64}", "1")
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        async {
            let span = tracing::info_span!("kernel.http_clients.w3c_trace_propagation");
            arkhe_telemetry::restore_parent(&span, &incoming);

            async {
                // (a) HttpSettlementRpc chamado dentro do runtime Tokio (aciona std::thread::spawn).
                let seal = sample_seal();
                let req = sample_request(&seal);
                let settlement_rpc = HttpSettlementRpc::new(
                    SettlementBridgeConfig::new(
                        [0x22; 20],
                        [0x33; 20],
                        format!("http://{settlement_addr}"),
                    )
                    .with_timeout(Duration::from_secs(2))
                    .with_poll_interval(Duration::from_millis(1)),
                );
                let outcome = settlement_rpc
                    .settle(&req)
                    .expect("HttpSettlementRpc::settle deve suceder contra servidor local");
                assert_eq!(
                    outcome,
                    RpcOutcome::Mined {
                        tx_hash: [0x99; 32]
                    }
                );

                // (b) HttpRekorSubmitter POST + GET de 409 Conflict.
                let submitter = HttpRekorSubmitter::from_secret_bytes(
                    format!("http://{rekor_addr}"),
                    DEFAULT_REKOR_ORIGIN,
                    &[0x55u8; 32],
                )
                .expect("HttpRekorSubmitter válido");
                let _ = submitter.submit_checkpoint_digest(&[0xAAu8; 32]).await;

                // (c) EvmStaticCallGroth16Verifier::execute_eth_call chamado dentro do runtime Tokio (aciona std::thread::spawn).
                let verifier = EvmStaticCallGroth16Verifier::new(
                    format!("http://{verifier_addr}"),
                    [0x22; 20],
                )
                .with_timeout(Duration::from_secs(2));
                let anchor = btc_op_return(&[0x44; 32]);
                let verified = verifier.verify(PHASE0_SELECTOR, &seal, &anchor).expect(
                    "EvmStaticCallGroth16Verifier::verify deve suceder contra servidor local",
                );
                assert!(verified);
            }
            .instrument(span)
            .await;
        }
        .with_subscriber(subscriber)
        .await;

        settlement_handle.join().expect("join settlement");
        rekor_handle.join().expect("join rekor");
        verifier_handle.join().expect("join verifier");

        let settlement_reqs = settlement_requests.lock().unwrap();
        assert_eq!(
            settlement_reqs.len(),
            2,
            "HttpSettlementRpc deve emitir POST de envio e POST de recibo"
        );
        for (idx, raw) in settlement_reqs.iter().enumerate() {
            let tp = extract_header_value(raw, "traceparent").unwrap_or_else(|| {
                panic!("HttpSettlementRpc req #{idx} sem header traceparent:\n{raw}")
            });
            assert!(
                tp.starts_with(&expected_traceparent_prefix),
                "HttpSettlementRpc req #{idx} traceparent inesperado: {tp}"
            );
            assert_eq!(
                extract_header_value(raw, "tracestate").as_deref(),
                Some(expected_tracestate),
                "HttpSettlementRpc req #{idx} tracestate inesperado"
            );
        }

        let rekor_reqs = rekor_requests.lock().unwrap();
        assert_eq!(
            rekor_reqs.len(),
            2,
            "HttpRekorSubmitter deve emitir POST e GET de 409 Conflict"
        );
        assert!(rekor_reqs[0].starts_with("POST /api/v1/log/entries "));
        assert!(rekor_reqs[1].starts_with("GET /api/v1/log/entries/test-entry "));
        for (idx, raw) in rekor_reqs.iter().enumerate() {
            let tp = extract_header_value(raw, "traceparent").unwrap_or_else(|| {
                panic!("HttpRekorSubmitter req #{idx} sem header traceparent:\n{raw}")
            });
            assert!(
                tp.starts_with(&expected_traceparent_prefix),
                "HttpRekorSubmitter req #{idx} traceparent inesperado: {tp}"
            );
            assert_eq!(
                extract_header_value(raw, "tracestate").as_deref(),
                Some(expected_tracestate),
                "HttpRekorSubmitter req #{idx} tracestate inesperado"
            );
        }

        let verifier_reqs = verifier_requests.lock().unwrap();
        assert_eq!(
            verifier_reqs.len(),
            1,
            "EvmStaticCallGroth16Verifier deve emitir 1 POST eth_call"
        );
        let verifier_tp =
            extract_header_value(&verifier_reqs[0], "traceparent").unwrap_or_else(|| {
                panic!(
                    "EvmStaticCallGroth16Verifier sem header traceparent:\n{}",
                    verifier_reqs[0]
                )
            });
        assert!(
            verifier_tp.starts_with(&expected_traceparent_prefix),
            "EvmStaticCallGroth16Verifier traceparent inesperado: {verifier_tp}"
        );
        assert_eq!(
            extract_header_value(&verifier_reqs[0], "tracestate").as_deref(),
            Some(expected_tracestate),
            "EvmStaticCallGroth16Verifier tracestate inesperado"
        );

        let _ = provider.shutdown();
    }
}
