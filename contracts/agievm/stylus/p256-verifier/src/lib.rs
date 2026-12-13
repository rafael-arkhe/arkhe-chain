//! Contrato Arbitrum Stylus isolado `P256StylusVerifier` para o AGIEVM Stage 3.
//!
//! Expõe o ponto de entrada compatível com EVM:
//! `verify(bytes32 messageHash, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) external view returns (bool)`
//!
//! Não possui nenhuma dependência de `arkhe-core`, `arkhe-gate` ou `arkhe-kernel`.

#![cfg_attr(
    all(feature = "stylus", not(any(test, feature = "export-abi"))),
    no_std
)]

pub mod p256_verify;

pub use p256_verify::{verify_p256, P256_HALF_N, P256_N, P256_P};

/// Assinatura ABI canônica do ponto de entrada EVM do `P256StylusVerifier`.
pub const VERIFY_ABI_SIGNATURE: &str = "verify(bytes32,bytes32,bytes32,bytes32,bytes32)";

/// Seletor EVM de 4 bytes: `keccak256("verify(bytes32,bytes32,bytes32,bytes32,bytes32)")[0..4]`.
pub const VERIFY_SELECTOR: [u8; 4] = [0x7c, 0xd6, 0x33, 0xd8];

/// Tamanho exato do calldata EVM para `verify(bytes32,bytes32,bytes32,bytes32,bytes32)`:
/// 4 bytes de seletor + 5 palavras de 32 bytes = 164 bytes.
pub const VERIFY_CALLDATA_LEN: usize = 4 + 5 * 32;

/// Codifica os argumentos no formato ABI EVM exato esperado por `ActionGate.sol`.
pub fn encode_verify_calldata(
    message_hash: [u8; 32],
    r: [u8; 32],
    s: [u8; 32],
    qx: [u8; 32],
    qy: [u8; 32],
) -> [u8; VERIFY_CALLDATA_LEN] {
    let mut out = [0u8; VERIFY_CALLDATA_LEN];
    out[0..4].copy_from_slice(&VERIFY_SELECTOR);
    out[4..36].copy_from_slice(&message_hash);
    out[36..68].copy_from_slice(&r);
    out[68..100].copy_from_slice(&s);
    out[100..132].copy_from_slice(&qx);
    out[132..164].copy_from_slice(&qy);
    out
}

/// Despacha calldata EVM bruto (164 bytes) e retorna a palavra ABI de 32 bytes (`bool`).
pub fn dispatch_evm_calldata(calldata: &[u8]) -> Option<[u8; 32]> {
    if calldata.len() != VERIFY_CALLDATA_LEN || calldata[0..4] != VERIFY_SELECTOR {
        return None;
    }

    let mut message_hash = [0u8; 32];
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    let mut qx = [0u8; 32];
    let mut qy = [0u8; 32];

    message_hash.copy_from_slice(&calldata[4..36]);
    r.copy_from_slice(&calldata[36..68]);
    s.copy_from_slice(&calldata[68..100]);
    qx.copy_from_slice(&calldata[100..132]);
    qy.copy_from_slice(&calldata[132..164]);

    let valid = verify_p256(message_hash, r, s, qx, qy);
    let mut ret = [0u8; 32];
    ret[31] = u8::from(valid);
    Some(ret)
}

#[cfg(feature = "stylus")]
extern crate alloc;

#[cfg(feature = "stylus")]
#[allow(unexpected_cfgs)]
mod stylus_contract {
    use alloc::vec;
    use alloc::vec::Vec;

    use stylus_sdk::alloy_primitives::FixedBytes;
    use stylus_sdk::prelude::*;

    use crate::p256_verify::verify_p256;

    sol_storage! {
        #[entrypoint]
        pub struct P256StylusVerifier {}
    }

    #[public]
    impl P256StylusVerifier {
        /// Ponto de entrada EVM compatível com `IP256StylusVerifier.verify`.
        pub fn verify(
            &self,
            message_hash: FixedBytes<32>,
            r: FixedBytes<32>,
            s: FixedBytes<32>,
            qx: FixedBytes<32>,
            qy: FixedBytes<32>,
        ) -> bool {
            verify_p256(message_hash.0, r.0, s.0, qx.0, qy.0)
        }
    }
}

#[cfg(feature = "stylus")]
pub use stylus_contract::P256StylusVerifier;
