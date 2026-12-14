use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};

use crate::ChainError;

pub const PHASE0_SELECTOR: [u8; 4] = [0x73, 0xc4, 0x57, 0xba];
pub const SEAL_LEN: usize = 260;

pub fn check_shape(selector: [u8; 4], seal: &[u8], anchor: &[u8; 37]) -> Result<(), ChainError> {
    if selector != PHASE0_SELECTOR {
        return Err(ChainError::InvalidSelector);
    }
    if seal.len() != SEAL_LEN {
        return Err(ChainError::InvalidSealLength {
            expected: SEAL_LEN,
            got: seal.len(),
        });
    }
    if &anchor[..5] != b"ARKHE" {
        return Err(ChainError::InvalidAnchorPrefix);
    }
    Ok(())
}

pub trait Groth16Verifier {
    fn verify(&self, selector: [u8; 4], seal: &[u8], anchor: &[u8; 37])
        -> Result<bool, ChainError>;
}

/// No verifier contract is deployed.
#[derive(Debug, Default, Clone, Copy)]
pub struct UndeployedVerifier;

impl Groth16Verifier for UndeployedVerifier {
    fn verify(
        &self,
        _selector: [u8; 4],
        _seal: &[u8],
        _anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        Err(ChainError::VerifierAbsent)
    }
}

/// Deployed stand-in for `Groth16Verifier.sol`: shape is checked, then the
/// proof is rejected. Pairing is not executed.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectingVerifier;

impl Groth16Verifier for RejectingVerifier {
    fn verify(
        &self,
        selector: [u8; 4],
        seal: &[u8],
        anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        check_shape(selector, seal, anchor)?;
        Ok(false)
    }
}

/// Verifying key for BN254 Groth16 proofs over a single public input derived
/// from the 32-byte state root in the 37-byte `"ARKHE" || state_root` anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bn254VerifyingKey {
    pub alpha1: G1Affine,
    pub beta2: G2Affine,
    pub gamma2: G2Affine,
    pub delta2: G2Affine,
    pub ic: [G1Affine; 2],
}

impl Bn254VerifyingKey {
    /// Validates that every verifying key point is non-zero, on the BN254 curve,
    /// and in the prime-order subgroup.
    pub fn is_valid(&self) -> bool {
        is_valid_g1(&self.alpha1)
            && is_valid_g2(&self.beta2)
            && is_valid_g2(&self.gamma2)
            && is_valid_g2(&self.delta2)
            && is_valid_g1(&self.ic[0])
            && is_valid_g1(&self.ic[1])
    }
}

/// Real BN254 Groth16 pairing verifier using `ark-bn254`, `ark-ec`, and `ark-ff`.
///
/// Matches the EIP-197 strict `< PRIME_Q` base-field reduction and prime-order
/// subgroup checks from `contracts/cosmwasm/bn254-groth16-verifier/src/bn254.rs`.
///
/// 260-byte seal layout (big-endian, EIP-197):
/// - `seal[0..4]`: 4-byte selector (must equal `selector`)
/// - `seal[4..68]`: G1 point `A` (`x` 32B, `y` 32B)
/// - `seal[68..196]`: G2 point `B` (`x_im` 32B, `x_re` 32B, `y_im` 32B, `y_re` 32B)
/// - `seal[196..260]`: G1 point `C` (`x` 32B, `y` 32B)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArkworksBn254Groth16Verifier {
    vk: Bn254VerifyingKey,
}

impl ArkworksBn254Groth16Verifier {
    pub fn new(vk: Bn254VerifyingKey) -> Result<Self, ChainError> {
        if !vk.is_valid() {
            return Err(ChainError::ProofRejected);
        }
        Ok(Self { vk })
    }

    pub fn verifying_key(&self) -> &Bn254VerifyingKey {
        &self.vk
    }
}

fn is_valid_g1(pt: &G1Affine) -> bool {
    !pt.is_zero() && pt.is_on_curve() && pt.is_in_correct_subgroup_assuming_on_curve()
}

fn is_valid_g2(pt: &G2Affine) -> bool {
    !pt.is_zero() && pt.is_on_curve() && pt.is_in_correct_subgroup_assuming_on_curve()
}

fn parse_fq_be(bytes: &[u8]) -> Option<Fq> {
    if bytes.len() != 32 {
        return None;
    }
    let fq = Fq::from_be_bytes_mod_order(bytes);
    // Strict canonical check (< PRIME_Q) matching EIP-197 and bn254-groth16-verifier.
    let canonical = fq.into_bigint().to_bytes_be();
    if canonical.as_slice() != bytes {
        return None;
    }
    Some(fq)
}

fn parse_g1_be(bytes: &[u8]) -> Option<G1Affine> {
    if bytes.len() != 64 {
        return None;
    }
    let x = parse_fq_be(&bytes[0..32])?;
    let y = parse_fq_be(&bytes[32..64])?;
    let pt = G1Affine::new_unchecked(x, y);
    if !is_valid_g1(&pt) {
        return None;
    }
    Some(pt)
}

/// Decodes a G2 point in EIP-197 order: `[x_im, x_re, y_im, y_re]`.
fn parse_g2_be(bytes: &[u8]) -> Option<G2Affine> {
    if bytes.len() != 128 {
        return None;
    }
    let x_im = parse_fq_be(&bytes[0..32])?;
    let x_re = parse_fq_be(&bytes[32..64])?;
    let y_im = parse_fq_be(&bytes[64..96])?;
    let y_re = parse_fq_be(&bytes[96..128])?;
    let pt = G2Affine::new_unchecked(Fq2::new(x_re, x_im), Fq2::new(y_re, y_im));
    if !is_valid_g2(&pt) {
        return None;
    }
    Some(pt)
}

/// Encodes `(selector, A, B, C)` into the canonical 260-byte EIP-197 seal layout.
pub fn encode_bn254_seal(
    selector: [u8; 4],
    a: G1Affine,
    b: G2Affine,
    c: G1Affine,
) -> [u8; SEAL_LEN] {
    let mut seal = [0u8; SEAL_LEN];
    seal[0..4].copy_from_slice(&selector);
    seal[4..36].copy_from_slice(&a.x.into_bigint().to_bytes_be());
    seal[36..68].copy_from_slice(&a.y.into_bigint().to_bytes_be());
    seal[68..100].copy_from_slice(&b.x.c1.into_bigint().to_bytes_be());
    seal[100..132].copy_from_slice(&b.x.c0.into_bigint().to_bytes_be());
    seal[132..164].copy_from_slice(&b.y.c1.into_bigint().to_bytes_be());
    seal[164..196].copy_from_slice(&b.y.c0.into_bigint().to_bytes_be());
    seal[196..228].copy_from_slice(&c.x.into_bigint().to_bytes_be());
    seal[228..260].copy_from_slice(&c.y.into_bigint().to_bytes_be());
    seal
}

impl Groth16Verifier for ArkworksBn254Groth16Verifier {
    fn verify(
        &self,
        selector: [u8; 4],
        seal: &[u8],
        anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        check_shape(selector, seal, anchor)?;
        if seal[0..4] != selector {
            return Ok(false);
        }
        if !self.vk.is_valid() {
            return Ok(false);
        }

        let Some(a) = parse_g1_be(&seal[4..68]) else {
            return Ok(false);
        };
        let Some(b) = parse_g2_be(&seal[68..196]) else {
            return Ok(false);
        };
        let Some(c) = parse_g1_be(&seal[196..260]) else {
            return Ok(false);
        };

        let public_input = Fr::from_be_bytes_mod_order(&anchor[5..37]);
        let vk_x = (G1Projective::from(self.vk.ic[0]) + self.vk.ic[1] * public_input).into_affine();

        let pairing = Bn254::multi_pairing(
            [-a, self.vk.alpha1, vk_x, c],
            [b, self.vk.beta2, self.vk.gamma2, self.vk.delta2],
        );
        Ok(pairing.0 == Field::ONE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AbsentRpc, RpcOutcome, SettlementRpc, ValidityBridge};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FlagVerifier {
        pass: bool,
    }

    impl Groth16Verifier for FlagVerifier {
        fn verify(
            &self,
            selector: [u8; 4],
            seal: &[u8],
            anchor: &[u8; 37],
        ) -> Result<bool, ChainError> {
            check_shape(selector, seal, anchor)?;
            Ok(self.pass)
        }
    }

    struct Receipt([u8; 32]);

    impl SettlementRpc for Receipt {
        fn settle(&self, request: &crate::SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
            let _ = request;
            Ok(RpcOutcome::Mined { tx_hash: self.0 })
        }
    }

    struct CountingRpc {
        tx_hash: [u8; 32],
        calls: AtomicUsize,
    }

    impl SettlementRpc for CountingRpc {
        fn settle(&self, _request: &crate::SettleRequest<'_>) -> Result<RpcOutcome, ChainError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(RpcOutcome::Mined {
                tx_hash: self.tx_hash,
            })
        }
    }

    fn fixture_bn254_verifier_and_proof(
        state_root: &[u8; 32],
    ) -> (ArkworksBn254Groth16Verifier, [u8; SEAL_LEN], [u8; 37]) {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let vk = Bn254VerifyingKey {
            alpha1: (g1 * Fr::from(2u64)).into_affine(),
            beta2: g2,
            gamma2: g2,
            delta2: g2,
            ic: [
                (g1 * Fr::from(3u64)).into_affine(),
                (g1 * Fr::from(5u64)).into_affine(),
            ],
        };
        let verifier = ArkworksBn254Groth16Verifier::new(vk).expect("valid BN254 VK");

        let mut anchor = [0u8; 37];
        anchor[..5].copy_from_slice(b"ARKHE");
        anchor[5..37].copy_from_slice(state_root);

        let x = Fr::from_be_bytes_mod_order(state_root);
        let a = (g1 * Fr::from(11u64)).into_affine();
        let b = (g2 * Fr::from(13u64)).into_affine();
        // e(-A, B) * e(alpha, beta) * e(ic0 + x*ic1, gamma) * e(C, delta) == 1
        // => -(11 * 13) + 2 + (3 + 5*x) + c_scalar == 0 (mod r)
        let c_scalar = Fr::from(143u64) - Fr::from(2u64) - (Fr::from(3u64) + Fr::from(5u64) * x);
        let c = (g1 * c_scalar).into_affine();

        let seal = encode_bn254_seal(PHASE0_SELECTOR, a, b, c);
        (verifier, seal, anchor)
    }

    #[test]
    fn test_submit_proof_fails_closed_when_verifier_absent() {
        let verifier = UndeployedVerifier;
        let mock_seal = vec![0u8; 260];
        let mock_anchor = [0u8; 37];
        let result = verifier.verify(PHASE0_SELECTOR, &mock_seal, &mock_anchor);
        assert_eq!(result, Err(ChainError::VerifierAbsent));
    }

    #[test]
    fn test_submit_proof_rejects_bad_shape() {
        let verifier = RejectingVerifier;
        let seal = vec![0xffu8; 260];
        let mut anchor = [0u8; 37];
        anchor[..5].copy_from_slice(b"ARKHE");
        assert_eq!(
            verifier.verify([0, 0, 0, 1], &seal, &anchor),
            Err(ChainError::InvalidSelector)
        );
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &[0xff; 10], &anchor),
            Err(ChainError::InvalidSealLength {
                expected: 260,
                got: 10
            })
        );
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &seal, &[0u8; 37]),
            Err(ChainError::InvalidAnchorPrefix)
        );
    }

    #[test]
    fn test_submit_proof_succeeds_with_valid_260b_seal() {
        let verifier = FlagVerifier { pass: true };
        let mock_seal = vec![0xffu8; 260];
        let mut mock_anchor = [0u8; 37];
        mock_anchor[..5].copy_from_slice(b"ARKHE");
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &mock_seal, &mock_anchor),
            Ok(true)
        );

        let bridge = ValidityBridge {
            evm_bridge_address: Some([0x22; 20]),
        };
        let root = [0x44; 32];
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &mock_seal,
                    &verifier,
                    &AbsentRpc,
                )
                .unwrap_err(),
            ChainError::RpcAbsent
        );
        let scripted = [0xab; 32];
        assert_ne!(scripted, *blake3::hash(&mock_seal).as_bytes());
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &mock_seal,
                    &verifier,
                    &Receipt(scripted),
                )
                .unwrap(),
            scripted
        );
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &mock_seal,
                    &FlagVerifier { pass: false },
                    &Receipt(scripted),
                )
                .unwrap_err(),
            ChainError::ProofRejected
        );
    }

    #[test]
    fn test_arkworks_bn254_verifier_accepts_real_proof_and_rejects_mutations() {
        let state_root = [0x42; 32];
        let (verifier, seal, anchor) = fixture_bn254_verifier_and_proof(&state_root);

        // 1. Real BN254 Groth16 proof is accepted.
        assert_eq!(verifier.verify(PHASE0_SELECTOR, &seal, &anchor), Ok(true));

        // 2. Mutated seal selector prefix is rejected.
        let mut bad_selector_seal = seal;
        bad_selector_seal[0] ^= 0x01;
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &bad_selector_seal, &anchor),
            Ok(false)
        );

        // 3. Mutated proof point byte in C is rejected.
        let mut mutated_c_seal = seal;
        mutated_c_seal[259] ^= 0x01;
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &mutated_c_seal, &anchor),
            Ok(false)
        );

        // 4. Non-canonical base-field coordinate (>= PRIME_Q) is rejected.
        let mut non_canonical_seal = seal;
        non_canonical_seal[4..36].fill(0xff);
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &non_canonical_seal, &anchor),
            Ok(false)
        );

        // 5. Mutated anchor state_root fails pairing verification.
        let mut mutated_anchor = anchor;
        mutated_anchor[36] ^= 0x01;
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &seal, &mutated_anchor),
            Ok(false)
        );

        // 6. ValidityBridge gates RPC submission behind real pairing verification.
        let bridge = ValidityBridge {
            evm_bridge_address: Some([0x22; 20]),
        };
        let rpc = CountingRpc {
            tx_hash: [0xcd; 32],
            calls: AtomicUsize::new(0),
        };

        // Mutated seal rejected before RPC is called.
        assert_eq!(
            bridge
                .submit_validity_proof(
                    7,
                    &state_root,
                    PHASE0_SELECTOR,
                    &mutated_c_seal,
                    &verifier,
                    &rpc,
                )
                .unwrap_err(),
            ChainError::ProofRejected
        );
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 0);

        // Mutated state root rejected before RPC is called.
        let mut other_root = state_root;
        other_root[0] ^= 0x01;
        assert_eq!(
            bridge
                .submit_validity_proof(7, &other_root, PHASE0_SELECTOR, &seal, &verifier, &rpc)
                .unwrap_err(),
            ChainError::ProofRejected
        );
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 0);

        // Valid proof passes pairing check and invokes RPC once.
        let tx_hash = bridge
            .submit_validity_proof(7, &state_root, PHASE0_SELECTOR, &seal, &verifier, &rpc)
            .unwrap();
        assert_eq!(tx_hash, [0xcd; 32]);
        assert_eq!(rpc.calls.load(Ordering::SeqCst), 1);
    }
}
