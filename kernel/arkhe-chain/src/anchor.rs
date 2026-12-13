use crate::error::ChainError;
use crate::ethereum::post_json_authenticated;
use arkhe_verify_core::anchor_attestation::{AnchorAttestation, AnchorChain, AnchorTrustPolicy};

pub const BTC_OP_RETURN_LEN: usize = 37;
const PREFIX: &[u8; 5] = b"ARKHE";

pub fn btc_op_return(state_root: &[u8; 32]) -> [u8; 37] {
    let mut out = [0u8; BTC_OP_RETURN_LEN];
    out[..5].copy_from_slice(PREFIX);
    out[5..].copy_from_slice(state_root);
    out
}

/// Accept only this crate's anchor: 37 bytes, `ARKHE` followed by `state_root`.
/// Any other length or prefix is rejected. This does not broadcast.
pub fn check_btc_op_return(bytes: &[u8], state_root: &[u8; 32]) -> Result<[u8; 37], ChainError> {
    let expected = btc_op_return(state_root);
    if bytes != expected {
        return Err(ChainError::InvalidAnchorPrefix);
    }
    Ok(expected)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorPlan {
    pub op_return: [u8; 37],
    pub evm_contract_address: String,
    /// Verdadeiro somente após submissão via `AnchorGatewayClient` e verificação offline da `AnchorAttestation`.
    pub broadcast: bool,
    /// Atestação k-of-n verificada offline retornada pelo gateway de ancoragem.
    pub attestation: Option<AnchorAttestation>,
}

/// Cliente do gateway unificado de ancoragem (`arkhe-anchor-gateway`).
pub trait AnchorGatewayClient {
    fn submit_anchor(&self, plan: &AnchorPlan) -> Result<AnchorAttestation, ChainError>;
}

/// Cliente HTTP/HTTPS autenticado com token Bearer para o `arkhe-anchor-gateway`.
#[derive(Debug, Clone)]
pub struct HttpAnchorGatewayClient {
    pub endpoint: String,
    pub bearer_token: String,
    pub chain: AnchorChain,
    pub chain_id: String,
    pub raw_tx_hex: Option<String>,
}

impl AnchorGatewayClient for HttpAnchorGatewayClient {
    fn submit_anchor(&self, plan: &AnchorPlan) -> Result<AnchorAttestation, ChainError> {
        if self.bearer_token.trim().is_empty() {
            return Err(ChainError::GatewayAuth);
        }
        let payload_digest = hex::encode(&plan.op_return[5..]);
        let body = match self.chain {
            AnchorChain::Bitcoin => serde_json::json!({
                "chain": "bitcoin",
                "chain_id": self.chain_id,
                "payload_digest": payload_digest,
                "raw_tx_hex": self.raw_tx_hex,
            }),
            AnchorChain::Ethereum => serde_json::json!({
                "chain": "ethereum",
                "chain_id": self.chain_id,
                "payload_digest": payload_digest,
                "raw_tx_hex": self.raw_tx_hex,
                "contract_address": plan.evm_contract_address,
            }),
            AnchorChain::Solana => serde_json::json!({
                "chain": "solana",
                "chain_id": self.chain_id,
                "payload_digest": payload_digest,
                "raw_tx_base64": self.raw_tx_hex,
            }),
        };
        let raw = post_json_authenticated(
            &self.endpoint,
            &body.to_string(),
            Some(self.bearer_token.as_str()),
        )?;
        serde_json::from_str(&raw).map_err(|_| ChainError::AnchorAttestation("malformed"))
    }
}

#[derive(Debug, Clone)]
pub struct AnchorPublisher {
    pub evm_contract_address: String,
}

impl AnchorPublisher {
    pub fn plan(&self, state_root: &[u8; 32]) -> Result<AnchorPlan, ChainError> {
        if !evm_address(&self.evm_contract_address) {
            return Err(ChainError::AnchorAddress);
        }
        let op_return = check_btc_op_return(&btc_op_return(state_root), state_root)?;
        Ok(AnchorPlan {
            op_return,
            evm_contract_address: self.evm_contract_address.clone(),
            broadcast: false,
            attestation: None,
        })
    }

    /// Submete o `AnchorPlan` ao gateway de ancoragem e marca `broadcast: true`
    /// somente após verificar a `AnchorAttestation` retornada contra as chaves
    /// de testemunhas fixadas e o `state_root` esperado.
    pub fn publish<C: AnchorGatewayClient>(
        &self,
        state_root: &[u8; 32],
        gateway: &C,
        trust: &AnchorTrustPolicy,
    ) -> Result<AnchorPlan, ChainError> {
        let mut plan = self.plan(state_root)?;
        let attestation = gateway.submit_anchor(&plan)?;
        attestation
            .verify(trust)
            .map_err(|_| ChainError::AnchorAttestation("unverified"))?;
        let expected_digest = hex::encode(state_root);
        let actual_digest = attestation
            .payload_digest
            .strip_prefix("0x")
            .unwrap_or(&attestation.payload_digest);
        if !actual_digest.eq_ignore_ascii_case(&expected_digest) {
            return Err(ChainError::AnchorAttestation("payload_mismatch"));
        }
        plan.broadcast = true;
        plan.attestation = Some(attestation);
        Ok(plan)
    }
}

fn evm_address(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("0x") else {
        return false;
    };
    rest.len() == 40 && rest.bytes().all(|b| b.is_ascii_hexdigit())
}
