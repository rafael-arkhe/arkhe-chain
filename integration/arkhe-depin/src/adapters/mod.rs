pub mod filecoin;
pub mod gensyn;
pub mod helium;
pub mod vangrid;

#[cfg(any(test, feature = "synthetic-adapters"))]
use crate::ProductionGuard;
use crate::{types::NativeReceipt, Error};

/// Normalização/validação estrutural para um DTO de recibo específico de provedor.
pub trait ReceiptAdapter {
    type Receipt;
    fn normalize(receipt: &Self::Receipt) -> Result<NativeReceipt, Error>;
    fn validate(receipt: &NativeReceipt) -> Result<(), Error>;
}

/// Despacha validação pelo provedor declarado no recibo em modo produção (default *fail-closed*).
/// Todos os adaptadores `SYNTHETIC_TEST_ONLY` são bloqueados automaticamente com `Error::SyntheticAdapterBlocked`.
pub fn validate_native_receipt(receipt: &NativeReceipt) -> Result<(), Error> {
    match receipt.provider {
        crate::types::DePINProvider::Gensyn => gensyn::GensynAdapter::validate(receipt),
        crate::types::DePINProvider::Filecoin => filecoin::FilecoinAdapter::validate(receipt),
        crate::types::DePINProvider::Helium => helium::HeliumAdapter::validate(receipt),
        crate::types::DePINProvider::Vangrid => vangrid::VangridAdapter::validate(receipt),
    }
}

/// Despacha validação pelo provedor declarado sob um `ProductionGuard` explícito.
#[cfg(any(test, feature = "synthetic-adapters"))]
pub fn validate_native_receipt_with_guard(
    receipt: &NativeReceipt,
    guard: &ProductionGuard,
) -> Result<(), Error> {
    match receipt.provider {
        crate::types::DePINProvider::Gensyn => {
            gensyn::GensynAdapter::validate_with_guard(receipt, guard)
        }
        crate::types::DePINProvider::Filecoin => {
            filecoin::FilecoinAdapter::validate_with_guard(receipt, guard)
        }
        crate::types::DePINProvider::Helium => {
            helium::HeliumAdapter::validate_with_guard(receipt, guard)
        }
        crate::types::DePINProvider::Vangrid => {
            vangrid::VangridAdapter::validate_with_guard(receipt, guard)
        }
    }
}

#[cfg(any(test, feature = "synthetic-adapters"))]
pub(crate) fn ensure_match(
    normalized: &NativeReceipt,
    receipt: &NativeReceipt,
) -> Result<(), Error> {
    if normalized.receipt_hash != receipt.receipt_hash
        || normalized.payload != receipt.payload
        || normalized.issued_at != receipt.issued_at
        || normalized.provider != receipt.provider
        || normalized.kind != receipt.kind
    {
        return Err(Error::InvalidReceipt("normalization mismatch"));
    }
    Ok(())
}
