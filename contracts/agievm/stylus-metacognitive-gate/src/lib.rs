//! Coprocessador Arbitrum Stylus sem estado (stateless): verificação Ed25519 e invariantes
//! numéricos em ponto fixo para o hub de governança EVM (`contracts/agievm/src/`).
//!
//! Executa em um único módulo WASM determinístico (zero `f64`, zero estado de governança,
//! zero ledger próprio, zero dependência de `arkhe-core`):
//! 1. Verificação criptográfica Ed25519 estrita (`ed25519-compact` sem `std`) compatível com
//!    `ISignatureVerifier.verify(...)` do `ActionGate.sol`;
//! 2. Validação stateless de invariantes numéricos MG-1 a MG-4 em aritmética inteira escalada
//!    por `FIXED_SCALE = 1_000_000` (norma L2, tolerância, hashes de pesos, escopos proibidos
//!    e limites de política recebidos do contrato Solidity autoritativo).
//!
//! Toda a governança, lista de signatários autorizados, mandato DAODAO/Agents DAO, anti-replay,
//! ledger append-only e mutação de `ModelRegistry.sol` permanecem exclusivamente no hub EVM.

#![cfg_attr(not(any(test, feature = "export-abi")), no_main)]
#![cfg_attr(not(any(test, feature = "export-abi")), no_std)]
extern crate alloc;

pub mod fixed_point;

use alloc::vec;
use alloc::vec::Vec;
use alloy_primitives::{Address, FixedBytes, U256};
use stylus_sdk::abi::Bytes;
use stylus_sdk::prelude::*;

use crate::fixed_point::{
    compute_proposal_signing_digest, compute_scope_hash_bytes, compute_weights_hash_fp_packed,
    is_forbidden_scope_bytes, recompute_l2_delta_fp_packed, verify_ed25519_strict,
    within_tolerance_fp, STATUS_AUTHORIZED_FOR_INTEGRATION, STATUS_REJECTED_AUTHORITY_VIOLATION,
    STATUS_REJECTED_BUDGET_EXHAUSTED, STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK,
    STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED, STATUS_REJECTED_DELTA_NORM_VIOLATION,
    STATUS_REJECTED_FALSIFIED_METRICS, STATUS_REJECTED_INVALID_METRICS,
    STATUS_REJECTED_INVALID_SIGNATURE, STATUS_REJECTED_STALE_PREDECESSOR,
};

sol_storage! {
    /// Coprocessador completamente sem estado: nenhum campo de governança, signatário ou ledger.
    #[entrypoint]
    pub struct StylusMetacognitiveGate {}
}

/// Avalia de forma pura e sem estado a assinatura Ed25519 e os invariantes numéricos
/// em ponto fixo de uma proposta de transição submetida pelo hub de governança EVM.
///
/// Retorna `(approved, status_code, recomputed_delta_norm_fp, model_hash_after, signing_digest)`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_stateless_transition(
    ids_and_predecessor: [FixedBytes<32>; 3],
    target_model_address: Address,
    target_scope: &[u8],
    metrics_fp: [u64; 4],
    policy_fp: [u64; 5],
    current_cumulative_delta_fp: u64,
    weights_before_raw: &[u8],
    weights_after_raw: &[u8],
    signer_pubkey: FixedBytes<32>,
    signature: &[u8],
) -> (bool, u8, u64, FixedBytes<32>, FixedBytes<32>) {
    let proposal_id = ids_and_predecessor[0];
    let model_id_after = ids_and_predecessor[1];
    let model_hash_before = ids_and_predecessor[2];

    let declared_delta_norm_fp = metrics_fp[0];
    let budget_ratio_fp = metrics_fp[1];
    let forgetting_estimate_fp = metrics_fp[2];
    let nonce = metrics_fp[3];

    let max_delta_norm_fp = policy_fp[0];
    let max_budget_ratio_fp = policy_fp[1];
    let max_forgetting_tolerance_fp = policy_fp[2];
    let max_cumulative_delta_norm_fp = policy_fp[3];
    let delta_tolerance_fp = policy_fp[4];

    let scope_hash = compute_scope_hash_bytes(target_scope);
    let opt_hash_after = compute_weights_hash_fp_packed(weights_after_raw);
    let hash_after_bytes = opt_hash_after.unwrap_or([0u8; 32]);

    let signing_digest = compute_proposal_signing_digest(
        &proposal_id.0,
        &model_id_after.0,
        &target_model_address.0 .0,
        &model_hash_before.0,
        &hash_after_bytes,
        &scope_hash,
        declared_delta_norm_fp,
        budget_ratio_fp,
        forgetting_estimate_fp,
        nonce,
    );
    let signing_digest_fb = FixedBytes::from(signing_digest);

    // 1. Verificação criptográfica Ed25519 estrita.
    if !verify_ed25519_strict(&signer_pubkey.0, &signing_digest, signature) {
        return (
            false,
            STATUS_REJECTED_INVALID_SIGNATURE,
            0,
            FixedBytes::ZERO,
            signing_digest_fb,
        );
    }

    // 2. Validação estrutural básica de identificadores e endereço.
    if proposal_id.is_zero() || model_id_after.is_zero() || target_model_address.is_zero() {
        return (
            false,
            STATUS_REJECTED_INVALID_METRICS,
            0,
            FixedBytes::ZERO,
            signing_digest_fb,
        );
    }

    // 3. Rejeição incondicional de escopos proibidos (segurança / governança / identidade).
    if is_forbidden_scope_bytes(target_scope) {
        return (
            false,
            STATUS_REJECTED_AUTHORITY_VIOLATION,
            0,
            FixedBytes::ZERO,
            signing_digest_fb,
        );
    }

    // 4. Integridade dos vetores quantizados e recomputação da norma L2 em ponto fixo.
    if weights_before_raw.is_empty()
        || weights_after_raw.is_empty()
        || !weights_before_raw.len().is_multiple_of(8)
        || weights_before_raw.len() != weights_after_raw.len()
    {
        return (
            false,
            STATUS_REJECTED_FALSIFIED_METRICS,
            0,
            FixedBytes::ZERO,
            signing_digest_fb,
        );
    }

    let Some(recomputed_delta_fp) =
        recompute_l2_delta_fp_packed(weights_before_raw, weights_after_raw)
    else {
        return (
            false,
            STATUS_REJECTED_INVALID_METRICS,
            0,
            FixedBytes::ZERO,
            signing_digest_fb,
        );
    };

    if !within_tolerance_fp(
        recomputed_delta_fp,
        declared_delta_norm_fp,
        delta_tolerance_fp,
    ) {
        return (
            false,
            STATUS_REJECTED_FALSIFIED_METRICS,
            recomputed_delta_fp,
            FixedBytes::ZERO,
            signing_digest_fb,
        );
    }

    let (Some(computed_hash_before), Some(computed_hash_after)) = (
        compute_weights_hash_fp_packed(weights_before_raw),
        opt_hash_after,
    ) else {
        return (
            false,
            STATUS_REJECTED_INVALID_METRICS,
            recomputed_delta_fp,
            FixedBytes::ZERO,
            signing_digest_fb,
        );
    };
    let hash_after_fb = FixedBytes::from(computed_hash_after);

    if model_hash_before.is_zero() || model_hash_before.0 != computed_hash_before {
        return (
            false,
            STATUS_REJECTED_STALE_PREDECESSOR,
            recomputed_delta_fp,
            hash_after_fb,
            signing_digest_fb,
        );
    }

    // 5. Verificação dos limites numéricos de política (MG-1..MG-3) fornecidos pelo hub EVM.
    if recomputed_delta_fp > max_delta_norm_fp {
        return (
            false,
            STATUS_REJECTED_DELTA_NORM_VIOLATION,
            recomputed_delta_fp,
            hash_after_fb,
            signing_digest_fb,
        );
    }
    if budget_ratio_fp > max_budget_ratio_fp {
        return (
            false,
            STATUS_REJECTED_BUDGET_EXHAUSTED,
            recomputed_delta_fp,
            hash_after_fb,
            signing_digest_fb,
        );
    }
    if forgetting_estimate_fp > max_forgetting_tolerance_fp {
        return (
            false,
            STATUS_REJECTED_CATASTROPHIC_FORGETTING_RISK,
            recomputed_delta_fp,
            hash_after_fb,
            signing_digest_fb,
        );
    }
    let Some(next_cum) = current_cumulative_delta_fp.checked_add(recomputed_delta_fp) else {
        return (
            false,
            STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
            recomputed_delta_fp,
            hash_after_fb,
            signing_digest_fb,
        );
    };
    if next_cum > max_cumulative_delta_norm_fp {
        return (
            false,
            STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
            recomputed_delta_fp,
            hash_after_fb,
            signing_digest_fb,
        );
    }

    (
        true,
        STATUS_AUTHORIZED_FOR_INTEGRATION,
        recomputed_delta_fp,
        hash_after_fb,
        signing_digest_fb,
    )
}

/// Verifica de forma pura e sem estado os compromissos `CompactHash32` e recomputa a norma L2
/// em ponto fixo (`FIXED_SCALE = 1_000_000`) sobre vetores `i64` big-endian empacotados.
///
/// Falha fechado retornando `(false, U256::ZERO)` quando qualquer buffer está vazio, desalinhado
/// a 8 bytes, tem comprimento divergente, falha na verificação de compromisso ou sofre overflow.
pub fn evaluate_l2_delta(
    model_hash_before: FixedBytes<32>,
    model_hash_after: FixedBytes<32>,
    weights_before_raw: &[u8],
    weights_after_raw: &[u8],
) -> (bool, U256) {
    if weights_before_raw.is_empty()
        || weights_after_raw.is_empty()
        || !weights_before_raw.len().is_multiple_of(8)
        || !weights_after_raw.len().is_multiple_of(8)
        || weights_before_raw.len() != weights_after_raw.len()
        || model_hash_before.is_zero()
        || model_hash_after.is_zero()
    {
        return (false, U256::ZERO);
    }

    let Some(computed_before) = compute_weights_hash_fp_packed(weights_before_raw) else {
        return (false, U256::ZERO);
    };
    let Some(computed_after) = compute_weights_hash_fp_packed(weights_after_raw) else {
        return (false, U256::ZERO);
    };
    if computed_before != model_hash_before.0 || computed_after != model_hash_after.0 {
        return (false, U256::ZERO);
    }

    let Some(recomputed_delta_fp) =
        recompute_l2_delta_fp_packed(weights_before_raw, weights_after_raw)
    else {
        return (false, U256::ZERO);
    };

    (true, U256::from(recomputed_delta_fp))
}

#[public]
impl StylusMetacognitiveGate {
    /// Interface compatível com `ISignatureVerifier.verify(...)` do `ActionGate.sol` para o esquema `ED25519`.
    pub fn verify(
        &self,
        message_hash: FixedBytes<32>,
        signature: Bytes,
        pubkey: Bytes,
        signature_scheme: FixedBytes<32>,
    ) -> (bool, FixedBytes<32>) {
        if signature_scheme != self.vm().native_keccak256(b"ED25519") {
            return (
                false,
                self.vm()
                    .native_keccak256(b"REJECTED_UNSUPPORTED_SIGNATURE_SCHEME"),
            );
        }
        if verify_ed25519_strict(&pubkey.0, message_hash.as_slice(), &signature.0) {
            (true, self.vm().native_keccak256(b"APPROVED"))
        } else {
            (
                false,
                self.vm().native_keccak256(b"REJECTED_INVALID_SIGNATURE"),
            )
        }
    }

    /// Coprocessador stateless de verificação Ed25519 e invariantes numéricos em ponto fixo.
    ///
    /// - `ids_and_predecessor = [proposal_id, model_id_after, model_hash_before]`
    /// - `metrics_fp = [declared_delta_norm_fp, budget_ratio_fp, forgetting_estimate_fp, nonce]`
    /// - `policy_fp = [max_delta_norm_fp, max_budget_ratio_fp, max_forgetting_tolerance_fp, max_cumulative_delta_norm_fp, delta_tolerance_fp]`
    #[allow(clippy::too_many_arguments)]
    pub fn verify_transition_invariants(
        &self,
        ids_and_predecessor: [FixedBytes<32>; 3],
        target_model_address: Address,
        target_scope: Bytes,
        metrics_fp: [u64; 4],
        policy_fp: [u64; 5],
        current_cumulative_delta_fp: u64,
        weights_before_packed: Bytes,
        weights_after_packed: Bytes,
        signer_pubkey: FixedBytes<32>,
        signature: Bytes,
    ) -> (bool, u8, u64, FixedBytes<32>, FixedBytes<32>) {
        evaluate_stateless_transition(
            ids_and_predecessor,
            target_model_address,
            &target_scope.0,
            metrics_fp,
            policy_fp,
            current_cumulative_delta_fp,
            &weights_before_packed.0,
            &weights_after_packed.0,
            signer_pubkey,
            &signature.0,
        )
    }

    /// Implementação stateless de produção de `IL2NormVerifier.verifyL2Delta` para `MetacognitiveGate.sol`.
    pub fn verify_l2_delta(
        &self,
        model_hash_before: FixedBytes<32>,
        model_hash_after: FixedBytes<32>,
        weights_before_packed: Bytes,
        weights_after_packed: Bytes,
    ) -> (bool, U256) {
        evaluate_l2_delta(
            model_hash_before,
            model_hash_after,
            &weights_before_packed.0,
            &weights_after_packed.0,
        )
    }
}

#[cfg(test)]
mod stateless_tests {
    use super::*;
    use crate::fixed_point::{compute_scope_hash, compute_weights_hash_fp, FIXED_SCALE};
    use alloc::vec::Vec;
    use ed25519_dalek::{Signer, SigningKey};

    fn pack_i64_be(values: &[i64]) -> Vec<u8> {
        let mut out = Vec::with_capacity(values.len() * 8);
        for v in values {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    #[test]
    fn stateless_coprocessor_verifies_valid_transition_and_rejects_violations() {
        let key = SigningKey::from_bytes(&[0x42u8; 32]);
        let pubkey = FixedBytes::from(key.verifying_key().to_bytes());
        let proposal_id = FixedBytes::from([0x11u8; 32]);
        let model_id_after = FixedBytes::from([0x22u8; 32]);
        let target_addr = Address::from([0x33u8; 20]);
        let w_before = [0i64, 0i64];
        let w_after = [3 * FIXED_SCALE as i64, 4 * FIXED_SCALE as i64]; // delta = 5_000_000
        let hash_before = FixedBytes::from(compute_weights_hash_fp(&w_before).unwrap());
        let hash_after = compute_weights_hash_fp(&w_after).unwrap();
        let scope = b"lifelong_projector.encoder";
        let scope_hash = compute_scope_hash("lifelong_projector.encoder");

        let digest = compute_proposal_signing_digest(
            &proposal_id.0,
            &model_id_after.0,
            &target_addr.0 .0,
            &hash_before.0,
            &hash_after,
            &scope_hash,
            5_000_000,
            200_000,
            50_000,
            1,
        );
        let sig = key.sign(&digest).to_bytes();

        let policy = [
            5_000_000,  // max_delta_norm_fp
            800_000,    // max_budget_ratio_fp
            150_000,    // max_forgetting_tolerance_fp
            10_000_000, // max_cumulative_delta_norm_fp
            1,          // delta_tolerance_fp
        ];

        // 1. Transição válida aprovada sem mutação de estado.
        let (ok, status, delta, out_hash, out_digest) = evaluate_stateless_transition(
            [proposal_id, model_id_after, hash_before],
            target_addr,
            scope,
            [5_000_000, 200_000, 50_000, 1],
            policy,
            0,
            &pack_i64_be(&w_before),
            &pack_i64_be(&w_after),
            pubkey,
            &sig,
        );
        assert!(ok);
        assert_eq!(status, STATUS_AUTHORIZED_FOR_INTEGRATION);
        assert_eq!(delta, 5_000_000);
        assert_eq!(out_hash.0, hash_after);
        assert_eq!(out_digest.0, digest);

        // 2. Assinatura adulterada falha fechado com STATUS_REJECTED_INVALID_SIGNATURE.
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        let (ok_bad, status_bad, _, _, _) = evaluate_stateless_transition(
            [proposal_id, model_id_after, hash_before],
            target_addr,
            scope,
            [5_000_000, 200_000, 50_000, 1],
            policy,
            0,
            &pack_i64_be(&w_before),
            &pack_i64_be(&w_after),
            pubkey,
            &bad_sig,
        );
        assert!(!ok_bad);
        assert_eq!(status_bad, STATUS_REJECTED_INVALID_SIGNATURE);

        // 3. Orçamento cumulativo excedido falha fechado.
        let (ok_cum, status_cum, _, _, _) = evaluate_stateless_transition(
            [proposal_id, model_id_after, hash_before],
            target_addr,
            scope,
            [5_000_000, 200_000, 50_000, 1],
            policy,
            6_000_000,
            &pack_i64_be(&w_before),
            &pack_i64_be(&w_after),
            pubkey,
            &sig,
        );
        assert!(!ok_cum);
        assert_eq!(status_cum, STATUS_REJECTED_CUMULATIVE_BUDGET_EXCEEDED);
    }

    #[test]
    fn verify_l2_delta_matches_parameterized_golden_vectors_and_fails_closed() {
        let decode32 = |s: &str| -> FixedBytes<32> {
            let raw = hex::decode(s).expect("hex 32 válido");
            FixedBytes::from_slice(&raw)
        };

        // 1. Triângulo 3-4-5 escalado por 1e6 -> delta = 5_000_000
        let v0_before = pack_i64_be(&[0, 0]);
        let v0_after = pack_i64_be(&[3_000_000, 4_000_000]);
        let v0_hb = decode32("9f4e4ede4cc04cf7b4a44220ffc737c553ff0338c8de75b8ea54a3f5df372b3e");
        let v0_ha = decode32("d41906594a830aa21b1b830821fb1bd061bc0aa2b66601b2e6e504d29010f1aa");
        assert_eq!(
            evaluate_l2_delta(v0_hb, v0_ha, &v0_before, &v0_after),
            (true, U256::from(5_000_000u64))
        );

        // 2. Pesos negativos e positivos -> delta = 5_000_000
        let v1_before = pack_i64_be(&[-1_500_000, 2_000_000, -500_000]);
        let v1_after = pack_i64_be(&[1_500_000, -2_000_000, -500_000]);
        let v1_hb = decode32("3d4cada5b6449720e8e49e9b25bec9c2217d1c0df69774bfb10cd52d5b201ddc");
        let v1_ha = decode32("a1a04acd0c8cc3cdf9367fcaef9571e48ba4d2a8ffb29ade11cb02cd75f4a694");
        assert_eq!(
            evaluate_l2_delta(v1_hb, v1_ha, &v1_before, &v1_after),
            (true, U256::from(5_000_000u64))
        );

        // 3. Delta zero
        let v2_raw = pack_i64_be(&[1_234_567, -7_654_321]);
        let v2_h = decode32("a2f9556cd3aedcbe5038f18e750454c123480ea0a76c220a35af4781ee9129e8");
        assert_eq!(
            evaluate_l2_delta(v2_h, v2_h, &v2_raw, &v2_raw),
            (true, U256::ZERO)
        );

        // 4. Escalar único (0 -> 2.5)
        let v3_before = pack_i64_be(&[0]);
        let v3_after = pack_i64_be(&[2_500_000]);
        let v3_hb = decode32("87614d2f0bc9ec873c6c2db186d1e13ad6f3136cfe8c67bfca4bdf186ffaba23");
        let v3_ha = decode32("d7fbf118d07a5061ac646c09ebd483b51b567716eb6b1217eff0aa18a6a14298");
        assert_eq!(
            evaluate_l2_delta(v3_hb, v3_ha, &v3_before, &v3_after),
            (true, U256::from(2_500_000u64))
        );

        // 5. Compromisso CompactHash32 adulterado -> falha fechado (false, 0)
        let bad_hash = decode32("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        assert_eq!(
            evaluate_l2_delta(v0_hb, bad_hash, &v0_before, &v0_after),
            (false, U256::ZERO)
        );

        // 6. Comprimento ímpar / desalinhado a 8 bytes -> falha fechado (false, 0)
        assert_eq!(
            evaluate_l2_delta(v0_hb, v0_ha, &[0u8; 7], &[1u8; 7]),
            (false, U256::ZERO)
        );

        // 7. Comprimentos divergentes -> falha fechado (false, 0)
        assert_eq!(
            evaluate_l2_delta(v3_hb, v0_ha, &v3_before, &v0_after),
            (false, U256::ZERO)
        );

        // 8. Buffers vazios -> falha fechado (false, 0)
        assert_eq!(
            evaluate_l2_delta(v3_hb, v3_ha, &[], &[]),
            (false, U256::ZERO)
        );

        // 9. Overflow de u128 com extremos i64::MIN -> i64::MAX -> falha fechado (false, 0)
        let ov_before = pack_i64_be(&[i64::MIN, i64::MIN]);
        let ov_after = pack_i64_be(&[i64::MAX, i64::MAX]);
        let ov_hb = decode32("35597528a08e9bcc8d3af00d4142204183888e1455226fceff3e83adf5cd9658");
        let ov_ha = decode32("38333cb81b172480c71baff28ac5cc0dfb2650d840562e2ec86d1a526a8612d2");
        assert_eq!(
            evaluate_l2_delta(ov_hb, ov_ha, &ov_before, &ov_after),
            (false, U256::ZERO)
        );
    }
}
