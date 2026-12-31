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

const FILECOIN_SYNTHETIC_REASON: &str =
    "recibo Filecoin sintético sem formato wire autenticado ou prova criptográfica de provedor";

/// Recibo de deal sintético proposto; não é um formato wire Filecoin autenticado.
/// Restrito exclusivamente a testes (`SYNTHETIC_TEST_ONLY`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilecoinDealReceipt {
    pub deal_id: String,
    pub provider_id: String,
    pub piece_cid: String,
    pub client_id: String,
    pub sealed_at: i64,
}

impl FilecoinDealReceipt {
    /// Normaliza em modo produção (default), falhando fechado com `Error::SyntheticAdapterBlocked`.
    pub fn to_native_receipt(&self) -> Result<NativeReceipt, Error> {
        FilecoinAdapter::normalize(self)
    }

    /// Normaliza sob um `ProductionGuard` explícito (falha fechado se em modo produção).
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn to_native_receipt_with_guard(
        &self,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        FilecoinAdapter::normalize_with_guard(self, guard)
    }
}

/// Adaptador sintético de Filecoin (`SYNTHETIC_TEST_ONLY`).
/// Qualquer chamada em modo produção (default) falha fechado.
pub struct FilecoinAdapter;

impl ReceiptAdapter for FilecoinAdapter {
    type Receipt = FilecoinDealReceipt;

    fn normalize(_receipt: &FilecoinDealReceipt) -> Result<NativeReceipt, Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: FILECOIN_SYNTHETIC_REASON,
        })
    }

    fn validate(_receipt: &NativeReceipt) -> Result<(), Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: FILECOIN_SYNTHETIC_REASON,
        })
    }
}

impl FilecoinAdapter {
    /// Classificação normativa explícita do adaptador sintético.
    pub const STATUS: &'static str = SYNTHETIC_TEST_ONLY;

    /// Normaliza em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn normalize(receipt: &FilecoinDealReceipt) -> Result<NativeReceipt, Error> {
        <Self as ReceiptAdapter>::normalize(receipt)
    }

    /// Valida em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn validate(receipt: &NativeReceipt) -> Result<(), Error> {
        <Self as ReceiptAdapter>::validate(receipt)
    }

    /// Normaliza um recibo sintético apenas quando `guard` habilita explicitamente `SYNTHETIC_TEST_ONLY`.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn normalize_with_guard(
        receipt: &FilecoinDealReceipt,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        guard.ensure_synthetic_allowed("FilecoinAdapter", FILECOIN_SYNTHETIC_REASON)?;
        if receipt.deal_id.trim().is_empty()
            || receipt.provider_id.trim().is_empty()
            || receipt.piece_cid.trim().is_empty()
            || receipt.client_id.trim().is_empty()
            || receipt.sealed_at < 0
        {
            return Err(Error::InvalidReceipt("invalid filecoin deal fields"));
        }
        let payload = serde_json::to_vec(receipt)?;
        Ok(NativeReceipt {
            provider: DePINProvider::Filecoin,
            kind: ReceiptKind::FilecoinDeal,
            receipt_hash: Digest32::blake3(b"ARKHE/DEPIN/RECEIPT/v1", &payload),
            payload,
            issued_at: receipt.sealed_at,
        })
    }

    /// Valida um recibo sintético apenas quando `guard` habilita explicitamente `SYNTHETIC_TEST_ONLY`.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn validate_with_guard(
        receipt: &NativeReceipt,
        guard: &ProductionGuard,
    ) -> Result<(), Error> {
        guard.ensure_synthetic_allowed("FilecoinAdapter", FILECOIN_SYNTHETIC_REASON)?;
        let decoded: FilecoinDealReceipt = serde_json::from_slice(&receipt.payload)?;
        ensure_match(&Self::normalize_with_guard(&decoded, guard)?, receipt)
    }
}
