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

const HELIUM_SYNTHETIC_REASON: &str =
    "recibo Helium sintético sem formato wire autenticado ou prova criptográfica de testemunhas";

/// Recibo de testemunho sintético proposto; não é um formato wire Helium autenticado.
/// Restrito exclusivamente a testes (`SYNTHETIC_TEST_ONLY`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeliumWitnessReceipt {
    pub hotspot_id: String,
    pub challenge_id: String,
    pub witnesses: Vec<String>,
    pub observed_at: i64,
}

impl HeliumWitnessReceipt {
    /// Normaliza em modo produção (default), falhando fechado com `Error::SyntheticAdapterBlocked`.
    pub fn to_native_receipt(&self) -> Result<NativeReceipt, Error> {
        HeliumAdapter::normalize(self)
    }

    /// Normaliza sob um `ProductionGuard` explícito (falha fechado se em modo produção).
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn to_native_receipt_with_guard(
        &self,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        HeliumAdapter::normalize_with_guard(self, guard)
    }
}

/// Adaptador sintético de Helium (`SYNTHETIC_TEST_ONLY`).
/// Qualquer chamada em modo produção (default) falha fechado.
pub struct HeliumAdapter;

impl ReceiptAdapter for HeliumAdapter {
    type Receipt = HeliumWitnessReceipt;

    fn normalize(_receipt: &HeliumWitnessReceipt) -> Result<NativeReceipt, Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: HELIUM_SYNTHETIC_REASON,
        })
    }

    fn validate(_receipt: &NativeReceipt) -> Result<(), Error> {
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            reason: HELIUM_SYNTHETIC_REASON,
        })
    }
}

impl HeliumAdapter {
    /// Classificação normativa explícita do adaptador sintético.
    pub const STATUS: &'static str = SYNTHETIC_TEST_ONLY;

    /// Normaliza em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn normalize(receipt: &HeliumWitnessReceipt) -> Result<NativeReceipt, Error> {
        <Self as ReceiptAdapter>::normalize(receipt)
    }

    /// Valida em modo produção (default): sempre falha fechado com `Error::SyntheticAdapterBlocked`.
    pub fn validate(receipt: &NativeReceipt) -> Result<(), Error> {
        <Self as ReceiptAdapter>::validate(receipt)
    }

    /// Normaliza um recibo sintético apenas quando `guard` habilita explicitamente `SYNTHETIC_TEST_ONLY`.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn normalize_with_guard(
        receipt: &HeliumWitnessReceipt,
        guard: &ProductionGuard,
    ) -> Result<NativeReceipt, Error> {
        guard.ensure_synthetic_allowed("HeliumAdapter", HELIUM_SYNTHETIC_REASON)?;
        if receipt.hotspot_id.trim().is_empty()
            || receipt.challenge_id.trim().is_empty()
            || receipt.witnesses.is_empty()
            || receipt.witnesses.iter().any(|w| w.trim().is_empty())
            || receipt
                .witnesses
                .iter()
                .enumerate()
                .any(|(i, w)| receipt.witnesses[..i].contains(w))
            || receipt.observed_at < 0
        {
            return Err(Error::InvalidReceipt("invalid helium witness fields"));
        }
        let payload = serde_json::to_vec(receipt)?;
        Ok(NativeReceipt {
            provider: DePINProvider::Helium,
            kind: ReceiptKind::HeliumWitness,
            receipt_hash: Digest32::blake3(b"ARKHE/DEPIN/RECEIPT/v1", &payload),
            payload,
            issued_at: receipt.observed_at,
        })
    }

    /// Valida um recibo sintético apenas quando `guard` habilita explicitamente `SYNTHETIC_TEST_ONLY`.
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn validate_with_guard(
        receipt: &NativeReceipt,
        guard: &ProductionGuard,
    ) -> Result<(), Error> {
        guard.ensure_synthetic_allowed("HeliumAdapter", HELIUM_SYNTHETIC_REASON)?;
        let decoded: HeliumWitnessReceipt = serde_json::from_slice(&receipt.payload)?;
        ensure_match(&Self::normalize_with_guard(&decoded, guard)?, receipt)
    }
}
