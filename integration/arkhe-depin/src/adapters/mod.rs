pub mod filecoin;
pub mod gensyn;
pub mod helium;
pub mod vangrid;

use crate::{types::NativeReceipt, Error, ProductionGuard};

/// Normalização/validação estrutural para um DTO de recibo específico de provedor.
pub trait ReceiptAdapter {
    type Receipt;
    fn normalize(receipt: &Self::Receipt) -> Result<NativeReceipt, Error>;
    fn validate(receipt: &NativeReceipt) -> Result<(), Error>;
}

/// Despacha validação pelo provedor declarado no recibo em modo produção (default *fail-closed*).
/// Adaptadores `SYNTHETIC_TEST_ONLY` (`GensynAdapter`, `FilecoinAdapter`, `HeliumAdapter`, `VangridAdapter`)
/// são bloqueados automaticamente.
pub fn validate_native_receipt(receipt: &NativeReceipt) -> Result<(), Error> {
    validate_native_receipt_with_guard(receipt, &ProductionGuard::production())
}

/// Despacha validação pelo provedor declarado sob um `ProductionGuard` explícito.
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
