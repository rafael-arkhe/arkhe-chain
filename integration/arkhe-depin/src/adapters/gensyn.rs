#[cfg(any(test, feature = "synthetic-adapters"))]
use crate::{
    adapters::ensure_match,
    types::{DePINProvider, ReceiptKind},
    ProductionGuard,
};
use crate::{adapters::ReceiptAdapter, types::NativeReceipt, Error, SYNTHETIC_TEST_ONLY};
#[cfg(any(test, feature = "synthetic-adapters"))]
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

const GENSYN_SYNTHETIC_REASON: &str =
    "recibo Gensyn Verde sintético sem formato wire autenticado ou verificação criptográfica da assinatura do árbitro";

/// Recibo de arbitragem Verde sintético proposto; não é um formato wire Gensyn autenticado.
/// Restrito exclusivamente a testes (`SYNTHETIC_TEST_ONLY`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdeReceipt {
    pub task_id: String,
    pub providers: Vec<String>,
    pub divergent_provider: String,
    pub divergence_op: String,
    pub referee_decision: String,
    pub referee_signature: Vec<u8>,
    pub completed_at: i64,
}

impl VerdeReceipt {
    /// Normaliza em modo produção (default), falhando fechado com `Error::SyntheticAdapterBlocked`.
    pub fn to_native_receipt(&self) -> Result<NativeReceipt, Error> {
        GensynAdapter::normalize(self)
    }

    /// Normaliza sob um `ProductionGuard` explícito (falha fechado se em modo produção).
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn to_native_receipt_with_guard(
        &self,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        GensynAdapter::normalize_with_guard(self, guard)
    }
}

/// Adaptador sintético de Gensyn (`SYNTHETIC_TEST_ONLY`).
/// Qualquer chamada em modo produção (default) falha fechado.
pub struct GensynAdapter;

impl ReceiptAdapter for GensynAdapter {
    type Receipt = VerdeReceipt;

    fn normalize(_receipt: &VerdeReceipt) -> Result<NativeReceipt, Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: GENSYN_SYNTHETIC_REASON,
        })
    }

    fn validate(_receipt: &NativeReceipt) -> Result<(), Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: GENSYN_SYNTHETIC_REASON,
        })
    }
}

impl GensynAdapter {
    /// Classificação normativa explícita do adaptador sintético.
    pub const STATUS: &'static str = SYNTHETIC_TEST_ONLY;

    /// Normaliza em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn normalize(receipt: &VerdeReceipt) -> Result<NativeReceipt, Error> {
        <Self as ReceiptAdapter>::normalize(receipt)
    }

    /// Valida em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn validate(receipt: &NativeReceipt) -> Result<(), Error> {
        <Self as ReceiptAdapter>::validate(receipt)
    }

    /// Validação estrutural e codificação JSON tipada apenas sob `guard` explícito `SYNTHETIC_TEST_ONLY`.
    /// A assinatura do árbitro é preservada, não autenticada.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn normalize_with_guard(
        receipt: &VerdeReceipt,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        guard.ensure_synthetic_allowed("GensynAdapter", GENSYN_SYNTHETIC_REASON)?;
        if receipt.task_id.trim().is_empty()
            || receipt.divergence_op.trim().is_empty()
            || receipt.referee_decision.trim().is_empty()
            || receipt.referee_signature.is_empty()
            || receipt.completed_at < 0
            || receipt.providers.len() < 2
            || receipt.providers.iter().any(|p| p.trim().is_empty())
            || !receipt.providers.contains(&receipt.divergent_provider)
            || receipt
                .providers
                .iter()
                .enumerate()
                .any(|(i, p)| receipt.providers[..i].contains(p))
        {
            return Err(Error::InvalidReceipt("invalid arbitration fields"));
        }
        let payload = serde_json::to_vec(receipt)?;
        Ok(NativeReceipt {
            provider: DePINProvider::Gensyn,
            kind: ReceiptKind::VerdeArbitration,
            receipt_hash: Digest32::blake3(b"ARKHE/DEPIN/RECEIPT/v1", &payload),
            payload,
            issued_at: receipt.completed_at,
        })
    }

    /// Valida um recibo sintético apenas quando `guard` habilita explicitamente `SYNTHETIC_TEST_ONLY`.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn validate_with_guard(
        receipt: &NativeReceipt,
        guard: &ProductionGuard,
    ) -> Result<(), Error> {
        guard.ensure_synthetic_allowed("GensynAdapter", GENSYN_SYNTHETIC_REASON)?;
        let decoded: VerdeReceipt = serde_json::from_slice(&receipt.payload)?;
        ensure_match(&Self::normalize_with_guard(&decoded, guard)?, receipt)
    }
}
