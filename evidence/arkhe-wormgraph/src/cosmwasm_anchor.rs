//! Transporte e verificador CosmWasm desacoplado para recibos ancorados em `ReceiptAnchor` na Juno.
//!
//! Permite que chamadores Rust verifiquem recibos ancorados na rede Juno e validem os limites
//! de confiança Axelar GMP (50 validadores, votação quadrática, quórum 2/3) sem acoplamento
//! ao transporte EVM JSON-RPC (`evm_anchor.rs`).

use crate::regenerate::AnchorError;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Códigos canônicos de rejeição espelhados do contrato CosmWasm `ReceiptAnchor`.
pub const REJECTED_HIGH_S_SIGNATURE: &str = "REJECTED_HIGH_S_SIGNATURE";
pub const REJECTED_RATE_LIMIT_EXCEEDED: &str = "REJECTED_RATE_LIMIT_EXCEEDED";
pub const REJECTED_UNAUTHORIZED_RELAYER: &str = "REJECTED_UNAUTHORIZED_RELAYER";
pub const REJECTED_UNAUTHORIZED_AXELAR_SOURCE: &str = "REJECTED_UNAUTHORIZED_AXELAR_SOURCE";
pub const REJECTED_INVALID_TRUST_DECLARATION: &str = "REJECTED_INVALID_TRUST_DECLARATION";

/// Limite padrão de transações patrocinadas por carteira no `x/feepay` da Juno.
pub const DEFAULT_FEEPAY_WALLET_LIMIT: u64 = 100;

/// Limites de confiança esperados para a ponte Axelar GMP na Juno.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AxelarTrustBounds {
    pub validator_set_size: u32,
    pub voting_model: String,
    pub quorum_numerator: u32,
    pub quorum_denominator: u32,
    pub axelar_chain_id: String,
}

impl AxelarTrustBounds {
    /// Declaração padrão verificável para Axelar GMP (50 validadores, quadratic voting, 2/3).
    pub fn canonical(axelar_chain_id: impl Into<String>) -> Self {
        Self {
            validator_set_size: 50,
            voting_model: "quadratic_voting".to_string(),
            quorum_numerator: 2,
            quorum_denominator: 3,
            axelar_chain_id: axelar_chain_id.into(),
        }
    }

    /// Valida em modo fail-closed os invariantes de confiança Axelar GMP.
    pub fn validate(&self) -> Result<(), AnchorError> {
        if self.validator_set_size != 50 {
            return Err(AnchorError(format!(
                "{REJECTED_INVALID_TRUST_DECLARATION}: validator_set_size deve ser 50, obtido {}",
                self.validator_set_size
            )));
        }
        if self.voting_model != "quadratic_voting" {
            return Err(AnchorError(format!(
                "{REJECTED_INVALID_TRUST_DECLARATION}: voting_model deve ser 'quadratic_voting', obtido '{}'",
                self.voting_model
            )));
        }
        if self.quorum_numerator != 2 || self.quorum_denominator != 3 {
            return Err(AnchorError(format!(
                "{REJECTED_INVALID_TRUST_DECLARATION}: quórum deve ser 2/3, obtido {}/{}",
                self.quorum_numerator, self.quorum_denominator
            )));
        }
        if self.axelar_chain_id.trim().is_empty() {
            return Err(AnchorError(format!(
                "{REJECTED_INVALID_TRUST_DECLARATION}: axelar_chain_id não pode ser vazio"
            )));
        }
        Ok(())
    }
}

/// Configuração do cliente CosmWasm/Juno para o contrato `ReceiptAnchor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosmWasmAnchorConfig {
    pub lcd_url: String,
    pub chain_id: String,
    pub contract_address: String,
    pub feepay_wallet_limit: u64,
    pub trust_bounds: AxelarTrustBounds,
}

impl CosmWasmAnchorConfig {
    pub fn new(
        lcd_url: impl Into<String>,
        chain_id: impl Into<String>,
        contract_address: impl Into<String>,
        axelar_chain_id: impl Into<String>,
    ) -> Result<Self, AnchorError> {
        let cfg = Self {
            lcd_url: lcd_url.into(),
            chain_id: chain_id.into(),
            contract_address: contract_address.into(),
            feepay_wallet_limit: DEFAULT_FEEPAY_WALLET_LIMIT,
            trust_bounds: AxelarTrustBounds::canonical(axelar_chain_id),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), AnchorError> {
        if self.lcd_url.trim().is_empty() {
            return Err(AnchorError("lcd_url não pode ser vazio".into()));
        }
        if self.chain_id.trim().is_empty() {
            return Err(AnchorError("chain_id não pode ser vazio".into()));
        }
        if !self.contract_address.starts_with("juno1") {
            return Err(AnchorError(format!(
                "contract_address Juno inválido (esperado prefixo 'juno1'): {}",
                self.contract_address
            )));
        }
        if self.feepay_wallet_limit == 0 || self.feepay_wallet_limit > 1_000_000 {
            return Err(AnchorError(format!(
                "feepay_wallet_limit fora do intervalo [1, 1000000]: {}",
                self.feepay_wallet_limit
            )));
        }
        self.trust_bounds.validate()
    }
}

/// Espelho Rust do `AnchoredReceipt` persistido no contrato CosmWasm `ReceiptAnchor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosmWasmAnchoredReceipt {
    pub source_chain: String,
    pub receipt_hash: String,
    pub parent_hash: String,
    pub sequence: u64,
    pub mmr_root: String,
    pub emitter_address: String,
    pub timestamp: u64,
    pub anchored_at: u64,
    pub signature: String,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub chat_seed: Option<String>,
    #[serde(default)]
    pub axelar_source_address: Option<String>,
}

/// Espelho Rust do `AnchorStateResponse` do contrato CosmWasm `ReceiptAnchor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosmWasmAnchorState {
    pub sequence: u64,
    pub latest_receipt_hash: String,
    pub mmr_root: String,
    pub max_peak_height: u8,
}

/// Expectativa local de um recibo a ser verificado na Juno.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedJunoReceipt {
    pub source_chain: String,
    pub receipt_hash: String,
    pub expected_parent_hash: Option<String>,
    pub expected_sequence: Option<u64>,
    pub expected_mmr_root: Option<String>,
}

/// Transporte abstrato para leitura do contrato CosmWasm `ReceiptAnchor` na Juno,
/// completamente desacoplado de EVM JSON-RPC.
#[async_trait]
pub trait CosmWasmAnchorTransport: Send + Sync {
    async fn fetch_receipt(
        &self,
        receipt_hash: &str,
    ) -> Result<Option<CosmWasmAnchoredReceipt>, AnchorError>;

    async fn fetch_receipt_by_sequence(
        &self,
        sequence: u64,
    ) -> Result<Option<CosmWasmAnchoredReceipt>, AnchorError>;

    async fn fetch_anchor_state(&self) -> Result<CosmWasmAnchorState, AnchorError>;

    async fn fetch_trust_declaration(&self) -> Result<Option<AxelarTrustBounds>, AnchorError>;
}

/// Constrói a query JSON canônica `get_receipt` para consultas smart CosmWasm.
pub fn encode_get_receipt_query(receipt_hash: &str) -> serde_json::Value {
    serde_json::json!({
        "get_receipt": {
            "receipt_hash": receipt_hash
        }
    })
}

/// Constrói a query JSON canônica `get_anchor_state` para consultas smart CosmWasm.
pub fn encode_get_anchor_state_query() -> serde_json::Value {
    serde_json::json!({
        "get_anchor_state": {}
    })
}

/// Constrói a query JSON canônica `get_trust_declaration` para consultas smart CosmWasm.
pub fn encode_get_trust_declaration_query() -> serde_json::Value {
    serde_json::json!({
        "get_trust_declaration": {}
    })
}

/// Verificador Rust de recibos ancorados na Juno via `CosmWasmAnchorTransport`.
#[derive(Clone)]
pub struct CosmWasmReceiptVerifier {
    transport: Arc<dyn CosmWasmAnchorTransport>,
}

impl std::fmt::Debug for CosmWasmReceiptVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CosmWasmReceiptVerifier").finish()
    }
}

impl CosmWasmReceiptVerifier {
    pub fn new(transport: Arc<dyn CosmWasmAnchorTransport>) -> Self {
        Self { transport }
    }

    /// Verifica se o contrato na Juno declara os limites de confiança Axelar GMP obrigatórios.
    pub async fn verify_trust_declaration(&self) -> Result<AxelarTrustBounds, AnchorError> {
        let decl = self
            .transport
            .fetch_trust_declaration()
            .await?
            .ok_or_else(|| {
                AnchorError(format!(
                    "{REJECTED_INVALID_TRUST_DECLARATION}: declaração de confiança Axelar ausente no contrato"
                ))
            })?;
        decl.validate()?;
        Ok(decl)
    }

    /// Verifica um recibo ancorado na Juno conferindo existência, cadeia de origem,
    /// encadeamento por `parent_hash`, sequência monotônica e `mmr_root`.
    pub async fn verify_receipt(
        &self,
        expected: &ExpectedJunoReceipt,
    ) -> Result<CosmWasmAnchoredReceipt, AnchorError> {
        let on_chain = self
            .transport
            .fetch_receipt(&expected.receipt_hash)
            .await?
            .ok_or_else(|| {
                AnchorError(format!(
                    "recibo não encontrado no ReceiptAnchor da Juno: {}",
                    expected.receipt_hash
                ))
            })?;

        if on_chain.receipt_hash != expected.receipt_hash {
            return Err(AnchorError(format!(
                "divergência em receipt_hash: esperado {}, obtido {}",
                expected.receipt_hash, on_chain.receipt_hash
            )));
        }
        if !on_chain
            .source_chain
            .eq_ignore_ascii_case(&expected.source_chain)
        {
            return Err(AnchorError(format!(
                "divergência em source_chain: esperado {}, obtido {}",
                expected.source_chain, on_chain.source_chain
            )));
        }
        if let Some(ref want_parent) = expected.expected_parent_hash {
            if &on_chain.parent_hash != want_parent {
                return Err(AnchorError(format!(
                    "divergência em parent_hash: esperado {}, obtido {}",
                    want_parent, on_chain.parent_hash
                )));
            }
        }
        if let Some(want_seq) = expected.expected_sequence {
            if on_chain.sequence != want_seq {
                return Err(AnchorError(format!(
                    "divergência em sequence: esperado {}, obtido {}",
                    want_seq, on_chain.sequence
                )));
            }
        }
        if let Some(ref want_root) = expected.expected_mmr_root {
            if !on_chain.mmr_root.eq_ignore_ascii_case(want_root) {
                return Err(AnchorError(format!(
                    "divergência em mmr_root: esperado {}, obtido {}",
                    want_root, on_chain.mmr_root
                )));
            }
        }

        let state = self.transport.fetch_anchor_state().await?;
        if state.sequence < on_chain.sequence {
            return Err(AnchorError(format!(
                "estado on-chain inconsistente: sequence global {} < sequence do recibo {}",
                state.sequence, on_chain.sequence
            )));
        }

        Ok(on_chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct MockCosmWasmTransport {
        receipts: HashMap<String, CosmWasmAnchoredReceipt>,
        state: CosmWasmAnchorState,
        trust: Option<AxelarTrustBounds>,
    }

    #[async_trait]
    impl CosmWasmAnchorTransport for MockCosmWasmTransport {
        async fn fetch_receipt(
            &self,
            receipt_hash: &str,
        ) -> Result<Option<CosmWasmAnchoredReceipt>, AnchorError> {
            Ok(self.receipts.get(receipt_hash).cloned())
        }

        async fn fetch_receipt_by_sequence(
            &self,
            sequence: u64,
        ) -> Result<Option<CosmWasmAnchoredReceipt>, AnchorError> {
            Ok(self
                .receipts
                .values()
                .find(|r| r.sequence == sequence)
                .cloned())
        }

        async fn fetch_anchor_state(&self) -> Result<CosmWasmAnchorState, AnchorError> {
            Ok(self.state.clone())
        }

        async fn fetch_trust_declaration(&self) -> Result<Option<AxelarTrustBounds>, AnchorError> {
            Ok(self.trust.clone())
        }
    }

    #[test]
    fn config_and_trust_bounds_fail_closed() {
        let valid = CosmWasmAnchorConfig::new(
            "https://lcd.uni.junonetwork.io",
            "uni-7",
            "juno1contract0000000000000000000000000000000",
            "axelar-testnet-lisbon-3",
        );
        assert!(valid.is_ok());

        let mut bad_trust = AxelarTrustBounds::canonical("axelar-dojo-1");
        bad_trust.validator_set_size = 49;
        assert!(bad_trust
            .validate()
            .unwrap_err()
            .0
            .contains(REJECTED_INVALID_TRUST_DECLARATION));
    }

    #[tokio::test]
    async fn verifier_validates_juno_receipt_and_trust_declaration_without_evm_rpc() {
        let hash = "0x1111111111111111111111111111111111111111111111111111111111111111".to_string();
        let zero = "0x0000000000000000000000000000000000000000000000000000000000000000".to_string();

        let mut receipts = HashMap::new();
        receipts.insert(
            hash.clone(),
            CosmWasmAnchoredReceipt {
                source_chain: "arbitrum".to_string(),
                receipt_hash: hash.clone(),
                parent_hash: zero.clone(),
                sequence: 1,
                mmr_root: hash.clone(),
                emitter_address: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                    .to_string(),
                timestamp: 1_765_000_000,
                anchored_at: 1_765_000_005,
                signature: "AAAA".to_string(),
                model_id: None,
                chat_seed: None,
                axelar_source_address: Some(
                    "1234567890abcdef1234567890abcdef12345678".to_string(),
                ),
            },
        );

        let transport = Arc::new(MockCosmWasmTransport {
            receipts,
            state: CosmWasmAnchorState {
                sequence: 1,
                latest_receipt_hash: hash.clone(),
                mmr_root: hash.clone(),
                max_peak_height: 0,
            },
            trust: Some(AxelarTrustBounds::canonical("axelar-dojo-1")),
        });

        let verifier = CosmWasmReceiptVerifier::new(transport);
        let decl = verifier.verify_trust_declaration().await.unwrap();
        assert_eq!(decl.validator_set_size, 50);
        assert_eq!(decl.voting_model, "quadratic_voting");

        let verified = verifier
            .verify_receipt(&ExpectedJunoReceipt {
                source_chain: "arbitrum".to_string(),
                receipt_hash: hash.clone(),
                expected_parent_hash: Some(zero),
                expected_sequence: Some(1),
                expected_mmr_root: Some(hash.clone()),
            })
            .await
            .unwrap();
        assert_eq!(verified.sequence, 1);

        // Divergência de mmr_root falha fechado.
        let mismatch = verifier
            .verify_receipt(&ExpectedJunoReceipt {
                source_chain: "arbitrum".to_string(),
                receipt_hash: hash,
                expected_parent_hash: None,
                expected_sequence: Some(1),
                expected_mmr_root: Some(
                    "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                        .to_string(),
                ),
            })
            .await;
        assert!(mismatch.is_err());
    }

    #[test]
    fn cosmwasm_anchor_schemas_reject_unknown_fields() {
        fn assert_rejects_unknown<T>(label: &str, mut value: serde_json::Value)
        where
            T: serde::de::DeserializeOwned + std::fmt::Debug,
        {
            serde_json::from_value::<T>(value.clone())
                .unwrap_or_else(|e| panic!("{label}: payload válido deve desserializar: {e}"));
            value
                .as_object_mut()
                .unwrap_or_else(|| panic!("{label}: esperado objeto JSON"))
                .insert("unexpected_field".to_string(), serde_json::json!(true));
            let err = serde_json::from_value::<T>(value).expect_err(&format!(
                "{label}: campo desconhecido deve ser rejeitado (fail-closed)"
            ));
            assert!(
                err.to_string().contains("unknown field"),
                "{label}: erro esperado contendo 'unknown field', obtido: {err}"
            );
        }

        let trust = AxelarTrustBounds::canonical("axelar-dojo-1");
        assert_rejects_unknown::<AxelarTrustBounds>(
            "AxelarTrustBounds",
            serde_json::to_value(&trust).unwrap(),
        );

        let cfg = CosmWasmAnchorConfig::new(
            "https://lcd.uni.junonetwork.io",
            "uni-7",
            "juno1contract0000000000000000000000000000000",
            "axelar-testnet-lisbon-3",
        )
        .unwrap();
        assert_rejects_unknown::<CosmWasmAnchorConfig>(
            "CosmWasmAnchorConfig",
            serde_json::to_value(&cfg).unwrap(),
        );

        // Valida também o caminho com campos #[serde(default)] omitidos no JSON LCD.
        let receipt_without_defaults = serde_json::json!({
            "source_chain": "arbitrum",
            "receipt_hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "parent_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "sequence": 1,
            "mmr_root": "0x1111111111111111111111111111111111111111111111111111111111111111",
            "emitter_address": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "timestamp": 1_765_000_000u64,
            "anchored_at": 1_765_000_005u64,
            "signature": "AAAA"
        });
        assert_rejects_unknown::<CosmWasmAnchoredReceipt>(
            "CosmWasmAnchoredReceipt",
            receipt_without_defaults,
        );

        let state = CosmWasmAnchorState {
            sequence: 1,
            latest_receipt_hash:
                "0x1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            mmr_root: "0x1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            max_peak_height: 0,
        };
        assert_rejects_unknown::<CosmWasmAnchorState>(
            "CosmWasmAnchorState",
            serde_json::to_value(&state).unwrap(),
        );

        let expected = ExpectedJunoReceipt {
            source_chain: "arbitrum".to_string(),
            receipt_hash: "0x1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            expected_parent_hash: None,
            expected_sequence: Some(1),
            expected_mmr_root: None,
        };
        assert_rejects_unknown::<ExpectedJunoReceipt>(
            "ExpectedJunoReceipt",
            serde_json::to_value(&expected).unwrap(),
        );
    }
}
