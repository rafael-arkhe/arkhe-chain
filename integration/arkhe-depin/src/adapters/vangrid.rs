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

const VANGRID_SYNTHETIC_REASON: &str =
    "recibo Vangrid sintético sem formato wire autenticado ou prova criptográfica de provedor";

/// Recibo de job sintético proposto; não é um formato wire Vangrid autenticado.
/// Restrito exclusivamente a testes (`SYNTHETIC_TEST_ONLY`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VangridJobReceipt {
    pub job_id: String,
    pub node_id: String,
    pub resource_class: String,
    pub input_commitment: String,
    pub output_commitment: String,
    pub completed_at: i64,
}

impl VangridJobReceipt {
    /// Normaliza em modo produção (default), falhando fechado com `Error::SyntheticAdapterBlocked`.
    pub fn to_native_receipt(&self) -> Result<NativeReceipt, Error> {
        VangridAdapter::normalize(self)
    }

    /// Normaliza sob um `ProductionGuard` explícito (falha fechado se em modo produção).
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn to_native_receipt_with_guard(
        &self,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        VangridAdapter::normalize_with_guard(self, guard)
    }
}

/// Adaptador sintético de Vangrid (`SYNTHETIC_TEST_ONLY`).
/// Qualquer chamada em modo produção (default) falha fechado.
pub struct VangridAdapter;

impl ReceiptAdapter for VangridAdapter {
    type Receipt = VangridJobReceipt;

    fn normalize(_receipt: &VangridJobReceipt) -> Result<NativeReceipt, Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: VANGRID_SYNTHETIC_REASON,
        })
    }

    fn validate(_receipt: &NativeReceipt) -> Result<(), Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: VANGRID_SYNTHETIC_REASON,
        })
    }
}

impl VangridAdapter {
    /// Classificação normativa explícita do adaptador sintético.
    pub const STATUS: &'static str = SYNTHETIC_TEST_ONLY;

    /// Normaliza em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn normalize(receipt: &VangridJobReceipt) -> Result<NativeReceipt, Error> {
        <Self as ReceiptAdapter>::normalize(receipt)
    }

    /// Valida em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn validate(receipt: &NativeReceipt) -> Result<(), Error> {
        <Self as ReceiptAdapter>::validate(receipt)
    }

    /// Normaliza um recibo sintético apenas quando `guard` habilita explicitamente `SYNTHETIC_TEST_ONLY`.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn normalize_with_guard(
        receipt: &VangridJobReceipt,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        guard.ensure_synthetic_allowed("VangridAdapter", VANGRID_SYNTHETIC_REASON)?;
        if receipt.job_id.trim().is_empty()
            || receipt.node_id.trim().is_empty()
            || receipt.resource_class.trim().is_empty()
            || receipt.input_commitment.trim().is_empty()
            || receipt.output_commitment.trim().is_empty()
            || receipt.completed_at < 0
        {
            return Err(Error::InvalidReceipt("invalid vangrid job fields"));
        }
        let payload = serde_json::to_vec(receipt)?;
        Ok(NativeReceipt {
            provider: DePINProvider::Vangrid,
            kind: ReceiptKind::VangridJob,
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
        guard.ensure_synthetic_allowed("VangridAdapter", VANGRID_SYNTHETIC_REASON)?;
        let decoded: VangridJobReceipt = serde_json::from_slice(&receipt.payload)?;
        ensure_match(&Self::normalize_with_guard(&decoded, guard)?, receipt)
    }
}
