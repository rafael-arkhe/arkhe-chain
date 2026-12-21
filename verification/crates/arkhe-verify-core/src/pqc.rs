//! Fachada unificada de política pós-quântica (ML-DSA-65 / NIST FIPS 204)
//! para os verificadores `aid`, `afir` e `rbb` em `arkhe-verify-core`.
//!
//! Toda verificação ML-DSA-65 impõe:
//! 1. Política de suíte explícita (por padrão [`SuitePolicy::mldsa65_only()`]);
//! 2. Registro obrigatório do contexto de separação de domínio em [`Fips204Context`];
//! 3. Validação estrita de comprimento de chave pública (`1952` bytes) e assinatura (`3309` bytes);
//! 4. Delegação direta para [`arkhe_verify_primitives::verify_ml_dsa_65_with_context_bytes`].

use arkhe_verify_primitives::verify_ml_dsa_65_with_context_bytes;
pub use arkhe_verify_primitives::{
    Fips204Context, SignatureError, SuiteId, SuitePolicy, FIPS204_CTX_AFIR_V2,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
use thiserror::Error;

/// Erros fail-closed retornados pela fachada de verificação pós-quântica.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PqcError {
    /// A suíte criptográfica foi rejeitada pela [`SuitePolicy`] configurada.
    #[error("suíte criptográfica rejeitada pela política pós-quântica")]
    PolicyRejected,
    /// O contexto FIPS 204 informado não está registrado em [`Fips204Context`].
    #[error("contexto FIPS 204 não registrado no registro canônico")]
    UnregisteredContext,
    /// Comprimento inválido da chave pública ML-DSA-65.
    #[error("esperados {expected} bytes de chave pública ML-DSA-65, recebidos {actual}")]
    WrongPublicKeyLength { expected: usize, actual: usize },
    /// Comprimento inválido da assinatura ML-DSA-65.
    #[error("esperados {expected} bytes de assinatura ML-DSA-65, recebidos {actual}")]
    WrongSignatureLength { expected: usize, actual: usize },
    /// Bytes de chave pública ML-DSA-65 malformados.
    #[error("chave pública ML-DSA-65 inválida")]
    InvalidPublicKey,
    /// Assinatura ML-DSA-65 inválida para a mensagem e contexto informados.
    #[error("assinatura ML-DSA-65 inválida")]
    InvalidSignature,
}

/// Retorna a política pós-quântica padrão estrita (`SuitePolicy::mldsa65_only()`).
pub fn default_policy() -> SuitePolicy {
    SuitePolicy::mldsa65_only()
}

/// Verifica uma assinatura ML-DSA-65 sob um [`Fips204Context`] tipado usando
/// [`SuitePolicy::mldsa65_only()`].
pub fn verify_mldsa65(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
    context: Fips204Context,
) -> Result<(), PqcError> {
    verify_mldsa65_with_policy(
        pk_bytes,
        message,
        sig_bytes,
        context.as_bytes(),
        SuiteId::MlDsa65,
        &SuitePolicy::mldsa65_only(),
    )
}

/// Verifica uma assinatura ML-DSA-65 com bytes brutos de contexto FIPS 204
/// usando [`SuitePolicy::mldsa65_only()`].
pub fn verify_mldsa65_with_context_bytes(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
    ctx: &[u8],
) -> Result<(), PqcError> {
    verify_mldsa65_with_policy(
        pk_bytes,
        message,
        sig_bytes,
        ctx,
        SuiteId::MlDsa65,
        &SuitePolicy::mldsa65_only(),
    )
}

/// Verifica uma assinatura ML-DSA-65 impondo [`SuitePolicy`], registro em
/// [`Fips204Context`] e validação estrita de comprimentos.
pub fn verify_mldsa65_with_policy(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
    ctx: &[u8],
    suite: SuiteId,
    policy: &SuitePolicy,
) -> Result<(), PqcError> {
    if suite != SuiteId::MlDsa65 {
        return Err(PqcError::PolicyRejected);
    }
    verify_mldsa_with_policy(pk_bytes, message, sig_bytes, ctx, suite, policy)
}

/// Verifica uma assinatura ML-DSA (`SuiteId::MlDsa65` ou, quando autorizado pela
/// [`SuitePolicy`] e habilitada a feature `rbb-pqc`, `SuiteId::MlDsa44`) impondo
/// política de suíte, registro obrigatório em [`Fips204Context`] e validação
/// estrita de comprimentos.
pub fn verify_mldsa_with_policy(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
    ctx: &[u8],
    suite: SuiteId,
    policy: &SuitePolicy,
) -> Result<(), PqcError> {
    policy
        .require_allowed(suite)
        .map_err(|_| PqcError::PolicyRejected)?;
    match suite {
        SuiteId::MlDsa65 => {
            if !Fips204Context::is_registered(ctx) {
                return Err(PqcError::UnregisteredContext);
            }
            if pk_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
                return Err(PqcError::WrongPublicKeyLength {
                    expected: ML_DSA_65_PUBLIC_KEY_LEN,
                    actual: pk_bytes.len(),
                });
            }
            if sig_bytes.len() != ML_DSA_65_SIGNATURE_LEN {
                return Err(PqcError::WrongSignatureLength {
                    expected: ML_DSA_65_SIGNATURE_LEN,
                    actual: sig_bytes.len(),
                });
            }
            verify_ml_dsa_65_with_context_bytes(message, sig_bytes, pk_bytes, ctx).map_err(|err| {
                match err {
                    SignatureError::UnregisteredContext => PqcError::UnregisteredContext,
                    SignatureError::WrongPublicKeyLength { expected, actual } => {
                        PqcError::WrongPublicKeyLength { expected, actual }
                    }
                    SignatureError::WrongSignatureLength { expected, actual } => {
                        PqcError::WrongSignatureLength { expected, actual }
                    }
                    SignatureError::InvalidPublicKey | SignatureError::WeakPublicKey => {
                        PqcError::InvalidPublicKey
                    }
                    SignatureError::InvalidSignature => PqcError::InvalidSignature,
                }
            })
        }
        #[cfg(feature = "rbb-pqc")]
        SuiteId::MlDsa44 => {
            if !Fips204Context::is_registered(ctx) {
                return Err(PqcError::UnregisteredContext);
            }
            if pk_bytes.len() != arkhe_pqc_core::ML_DSA_44_PK_LEN {
                return Err(PqcError::WrongPublicKeyLength {
                    expected: arkhe_pqc_core::ML_DSA_44_PK_LEN,
                    actual: pk_bytes.len(),
                });
            }
            if sig_bytes.len() != arkhe_pqc_core::ML_DSA_44_SIG_LEN {
                return Err(PqcError::WrongSignatureLength {
                    expected: arkhe_pqc_core::ML_DSA_44_SIG_LEN,
                    actual: sig_bytes.len(),
                });
            }
            arkhe_pqc_core::verify_ml_dsa_44(pk_bytes, message, sig_bytes, ctx).map_err(|err| {
                match err {
                    arkhe_pqc_core::PqcError::InvalidPublicKeyLength { expected, actual } => {
                        PqcError::WrongPublicKeyLength { expected, actual }
                    }
                    arkhe_pqc_core::PqcError::InvalidSignatureLength { expected, actual } => {
                        PqcError::WrongSignatureLength { expected, actual }
                    }
                    arkhe_pqc_core::PqcError::InvalidPublicKey => PqcError::InvalidPublicKey,
                    arkhe_pqc_core::PqcError::EmptyContext
                    | arkhe_pqc_core::PqcError::ContextTooLong { .. } => {
                        PqcError::UnregisteredContext
                    }
                    arkhe_pqc_core::PqcError::InvalidSignature => PqcError::InvalidSignature,
                    _ => PqcError::InvalidSignature,
                }
            })
        }
        #[cfg(not(feature = "rbb-pqc"))]
        SuiteId::MlDsa44 => Err(PqcError::PolicyRejected),
        SuiteId::Ed25519 | SuiteId::SlhDsaSha2_128s => Err(PqcError::PolicyRejected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;

    #[test]
    fn facade_verifies_registered_context_and_enforces_policy() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x31u8; 32]);
        let pk_bytes = pk.to_bytes();
        let message = b"arkhe-pqc-facade-test";
        let sig = sk
            .sign_deterministic(message, Fips204Context::AidV1.as_bytes())
            .expect("sign");

        assert_eq!(
            verify_mldsa65(&pk_bytes, message, &sig, Fips204Context::AidV1),
            Ok(())
        );
        assert_eq!(
            verify_mldsa65(&pk_bytes, message, &sig, Fips204Context::AfirV2),
            Err(PqcError::InvalidSignature)
        );
        assert_eq!(
            verify_mldsa65_with_context_bytes(&pk_bytes, message, &sig, b"unregistered"),
            Err(PqcError::UnregisteredContext)
        );
        assert_eq!(
            verify_mldsa65_with_context_bytes(&pk_bytes, message, &sig, b""),
            Err(PqcError::UnregisteredContext)
        );
        assert_eq!(
            verify_mldsa65_with_policy(
                &pk_bytes,
                message,
                &sig,
                Fips204Context::AidV1.as_bytes(),
                SuiteId::MlDsa44,
                &default_policy(),
            ),
            Err(PqcError::PolicyRejected)
        );
    }

    #[cfg(feature = "rbb-pqc")]
    #[test]
    fn facade_multi_suite_dispatches_mldsa44_under_rbb_compat_and_blocks_downgrade() {
        let (pk44, sk44) = arkhe_pqc_core::keygen_ml_dsa_44_from_seed(&[0x44u8; 32]);
        let pk44_bytes = pk44.to_bytes();
        let message = b"arkhe-pqc-facade-mldsa44-test";
        let ctx = Fips204Context::RbbEvidenceV3.as_bytes();
        let sig44 = sk44.sign_deterministic(message, ctx).expect("sign44");

        assert_eq!(
            verify_mldsa_with_policy(
                &pk44_bytes,
                message,
                &sig44,
                ctx,
                SuiteId::MlDsa44,
                &SuitePolicy::rbb_compat(),
            ),
            Ok(())
        );
        assert_eq!(
            verify_mldsa_with_policy(
                &pk44_bytes,
                message,
                &sig44,
                ctx,
                SuiteId::MlDsa44,
                &SuitePolicy::mldsa65_only(),
            ),
            Err(PqcError::PolicyRejected)
        );
        assert_eq!(
            verify_mldsa_with_policy(
                &pk44_bytes,
                message,
                &sig44,
                b"unregistered",
                SuiteId::MlDsa44,
                &SuitePolicy::rbb_compat(),
            ),
            Err(PqcError::UnregisteredContext)
        );
    }
}
