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
/// Tempo limite padrão de conexão TCP/TLS para liquidação EVM.
pub const DEFAULT_SETTLEMENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Tamanho máximo aceito para o corpo de resposta JSON-RPC de liquidação EVM (1 MiB).
pub const MAX_SETTLEMENT_RESPONSE_BYTES: usize = 1024 * 1024;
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
        validate_settlement_rpc_url(url)?;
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
        let rpc_url = self.config.rpc_url.clone();
        let auth = self.config.auth.clone();
        let timeout = self.config.timeout;
        let poll_interval = self.config.poll_interval;
        let max_poll_attempts = self.config.max_poll_attempts.max(1);
        let raw_tx_hex = format!("0x{}", hex::encode(raw_tx));

        let run_future = move || -> Result<RpcOutcome, ChainError> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| ChainError::RpcUnavailable)?;
            rt.block_on(async move {
                let client = build_settlement_http_client(timeout)?;

                let send_payload = json!({
                    "jsonrpc": "2.0",
                    "id": 1u64,
                    "method": "eth_sendRawTransaction",
                    "params": [raw_tx_hex]
                });
                let send_body =
                    post_jsonrpc(&client, &rpc_url, auth.as_ref(), &send_payload).await?;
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
                    let receipt_body =
                        post_jsonrpc(&client, &rpc_url, auth.as_ref(), &receipt_payload).await?;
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
        validate_settlement_rpc_url(&self.config.rpc_url)?;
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

fn is_forbidden_link_local_or_metadata_ip(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local(),
        Ok(std::net::IpAddr::V6(v6)) => {
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            let is_v4_embedded = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && (segs[5] == 0xffff || segs[5] == 0);
            is_v4_embedded && (segs[6] >> 8) == 169 && (segs[6] & 0xff) == 254
        }
        Err(_) => false,
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn validate_settlement_rpc_url(raw: &str) -> Result<String, ChainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('\0')
    {
        return Err(ChainError::RpcUnavailable);
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| ChainError::RpcUnavailable)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ChainError::RpcUnavailable);
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(ChainError::RpcUnavailable);
    }
    let host = parsed.host_str().ok_or(ChainError::RpcUnavailable)?;
    if is_forbidden_link_local_or_metadata_ip(host) {
        return Err(ChainError::RpcUnavailable);
    }
    if scheme == "http" && !is_loopback_host(host) {
        return Err(ChainError::RpcUnavailable);
    }
    Ok(parsed.to_string())
}

fn build_settlement_http_client(timeout: Duration) -> Result<reqwest::Client, ChainError> {
    let connect_timeout = DEFAULT_SETTLEMENT_CONNECT_TIMEOUT.min(timeout);
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .build()
        .map_err(|_| ChainError::RpcUnavailable)
}

async fn read_settlement_body_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ChainError> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(ChainError::RpcUnavailable);
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        if err.is_timeout() {
            ChainError::RpcTimeout
        } else {
            ChainError::RpcUnavailable
        }
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ChainError::RpcUnavailable);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn post_jsonrpc(
    client: &reqwest::Client,
    rpc_url: &str,
    auth: Option<&RpcAuth>,
    payload: &Value,
) -> Result<Value, ChainError> {
    let mut req = client.post(rpc_url).json(payload);
    if let Some(auth) = auth {
        req = auth.apply_reqwest(req)?;
    }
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
    let body = read_settlement_body_bounded(response, MAX_SETTLEMENT_RESPONSE_BYTES).await?;
    serde_json::from_slice::<Value>(&body).map_err(|_| ChainError::RpcUnavailable)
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

    fn sample_settle_request() -> (Vec<u8>, [u8; 20], [u8; 32]) {
        let mut seal = vec![0xabu8; SEAL_LEN];
        seal[..4].copy_from_slice(&PHASE0_SELECTOR);
        (seal, [0x11; 20], [0x42; 32])
    }

    #[test]
    fn http_settlement_rpc_fails_closed_on_unsafe_url_redirect_and_oversized_body() {
        let (seal, bridge, state_root) = sample_settle_request();
        let req = SettleRequest {
            bridge,
            block_number: 7,
            state_root,
            seal: &seal,
        };

        // 1. Rejeita URLs inseguras antes de qualquer conexão de rede.
        for bad_url in [
            "http://rpc.example.com:8545",
            "https://user:pass@rpc.example.com",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "http://[fe80::1]:8545",
            "http://[::ffff:169.254.169.254]:8545",
            "ftp://127.0.0.1:8545",
        ] {
            let cfg = SettlementBridgeConfig::new(bridge, [0x22; 20], bad_url)
                .with_timeout(Duration::from_millis(100));
            assert_eq!(
                cfg.validate(),
                Err(ChainError::RpcUnavailable),
                "SettlementBridgeConfig::validate deve rejeitar URL insegura: {bad_url}"
            );
            let rpc = HttpSettlementRpc::new(cfg);
            assert_eq!(
                rpc.settle(&req),
                Err(ChainError::RpcUnavailable),
                "HttpSettlementRpc::settle deve rejeitar URL insegura: {bad_url}"
            );
        }

        // 2. Rejeita redirecionamento HTTP 302 sem seguir para outro servidor.
        let evil_listener = TcpListener::bind("127.0.0.1:0").expect("bind evil listener");
        let evil_addr = evil_listener.local_addr().expect("evil local addr");
        let evil_hit = Arc::new(AtomicUsize::new(0));
        let evil_hit_bg = Arc::clone(&evil_hit);
        let evil_handle = std::thread::spawn(move || {
            let _ = evil_listener.set_nonblocking(true);
            let deadline = std::time::Instant::now() + Duration::from_millis(300);
            while std::time::Instant::now() < deadline {
                if let Ok((mut stream, _)) = evil_listener.accept() {
                    evil_hit_bg.fetch_add(1, Ordering::SeqCst);
                    let body = json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{}", "aa".repeat(32))}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect listener");
        let redirect_addr = redirect_listener.local_addr().expect("redirect local addr");
        let redirect_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = redirect_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let redirect_cfg =
            SettlementBridgeConfig::new(bridge, [0x22; 20], format!("http://{redirect_addr}"))
                .with_timeout(Duration::from_millis(500));
        let redirect_rpc = HttpSettlementRpc::new(redirect_cfg);
        assert_eq!(redirect_rpc.settle(&req), Err(ChainError::RpcUnavailable));
        redirect_handle.join().expect("join redirect server");
        evil_handle.join().expect("join evil server");
        assert_eq!(
            evil_hit.load(Ordering::SeqCst),
            0,
            "Policy::none() não pode seguir redirecionamento 302 na liquidação"
        );

        // 3. Rejeita resposta JSON-RPC acima de MAX_SETTLEMENT_RESPONSE_BYTES.
        let big_listener = TcpListener::bind("127.0.0.1:0").expect("bind big listener");
        let big_addr = big_listener.local_addr().expect("big local addr");
        let big_handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = big_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let pad = " ".repeat(MAX_SETTLEMENT_RESPONSE_BYTES + 128);
                let body = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x{}\"}}{pad}",
                    "aa".repeat(32)
                );
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        });

        let big_cfg = SettlementBridgeConfig::new(bridge, [0x22; 20], format!("http://{big_addr}"))
            .with_timeout(Duration::from_secs(2))
            .with_max_poll_attempts(1);
        let big_rpc = HttpSettlementRpc::new(big_cfg);
        assert_eq!(
            big_rpc.settle(&req),
            Err(ChainError::RpcUnavailable),
            "resposta acima de MAX_SETTLEMENT_RESPONSE_BYTES deve falhar fechado"
        );
        let _ = big_handle.join();
    }
}
