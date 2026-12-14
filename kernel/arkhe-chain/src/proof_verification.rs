use crate::ChainError;
use arkhe_bn254_groth16::{parse_fr_bytes, verify_groth16_eip197, Fr, VerifyingKey};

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

/// Verificador Groth16 BN254 canônico respaldado pelo crate `no_std` compartilhado
/// `arkhe-bn254-groth16`.
///
/// Valida o formato de 260 bytes do selo (`4 bytes de selector || 256 bytes de prova EIP-197`),
/// decodifica a raiz de estado de `anchor[5..37]` como escalar canônico em `F_r` e executa
/// `Bn254::multi_pairing` em modo fail-closed.
#[derive(Debug, Clone)]
pub struct Bn254Groth16Verifier {
    vk: VerifyingKey,
    extra_public_inputs: Vec<Fr>,
}

impl Bn254Groth16Verifier {
    /// Cria um verificador Groth16 BN254 cuja única entrada pública é a raiz de estado em `anchor[5..37]`.
    pub fn new(vk: VerifyingKey) -> Self {
        Self {
            vk,
            extra_public_inputs: Vec::new(),
        }
    }

    /// Cria um verificador Groth16 BN254 com entradas públicas adicionais além de `anchor[5..37]`
    /// (ex.: circuitos de 2 entradas como `contracts/cosmwasm/bn254-groth16-verifier`).
    pub fn with_extra_public_inputs(vk: VerifyingKey, extra_public_inputs: Vec<Fr>) -> Self {
        Self {
            vk,
            extra_public_inputs,
        }
    }
}

impl Groth16Verifier for Bn254Groth16Verifier {
    fn verify(
        &self,
        selector: [u8; 4],
        seal: &[u8],
        anchor: &[u8; 37],
    ) -> Result<bool, ChainError> {
        check_shape(selector, seal, anchor)?;
        if seal[..4] != selector {
            return Err(ChainError::InvalidSelector);
        }

        let state_root: [u8; 32] = anchor[5..37]
            .try_into()
            .expect("anchor possui exatamente 37 bytes");
        let root_fr = match parse_fr_bytes(&state_root) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };

        let mut public_inputs = Vec::with_capacity(1 + self.extra_public_inputs.len());
        public_inputs.push(root_fr);
        public_inputs.extend_from_slice(&self.extra_public_inputs);

        Ok(verify_groth16_eip197(&self.vk, &seal[4..], &public_inputs).unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AbsentRpc, RpcOutcome, SettlementRpc, ValidityBridge};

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

    /// Constrói a mesma chave e prova Groth16 BN254 determinística utilizada por
    /// `contracts/cosmwasm/bn254-groth16-verifier` e `DualFactorBn254Tee.t.sol`.
    fn shared_bn254_fixture(
        in0: arkhe_bn254_groth16::Fr,
        in1: arkhe_bn254_groth16::Fr,
    ) -> (arkhe_bn254_groth16::VerifyingKey, Vec<u8>) {
        use ark_ec::{AffineRepr, CurveGroup};
        use ark_ff::Field;
        use arkhe_bn254_groth16::{G1Affine, G2Affine, Groth16Proof, VerifyingKey};

        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        let alpha = Fr::from(2u64);
        let beta = Fr::from(3u64);
        let gamma = Fr::from(5u64);
        let delta = Fr::from(7u64);
        let ic0_s = Fr::from(11u64);
        let ic1_s = Fr::from(13u64);
        let ic2_s = Fr::from(17u64);

        let a_s = Fr::from(19u64);
        let b_s = Fr::from(23u64);
        let vk_x_s = ic0_s + ic1_s * in0 + ic2_s * in1;
        let c_s =
            (a_s * b_s - alpha * beta - vk_x_s * gamma) * delta.inverse().expect("delta não nulo");

        let vk = VerifyingKey {
            alpha1: (g1 * alpha).into_affine(),
            beta2: (g2 * beta).into_affine(),
            gamma2: (g2 * gamma).into_affine(),
            delta2: (g2 * delta).into_affine(),
            ic: vec![
                (g1 * ic0_s).into_affine(),
                (g1 * ic1_s).into_affine(),
                (g1 * ic2_s).into_affine(),
            ],
        };
        let proof = Groth16Proof {
            a: (g1 * a_s).into_affine(),
            b: (g2 * b_s).into_affine(),
            c: (g1 * c_s).into_affine(),
        };

        let mut seal = Vec::with_capacity(SEAL_LEN);
        seal.extend_from_slice(&PHASE0_SELECTOR);
        seal.extend_from_slice(&proof.to_eip197_bytes());
        (vk, seal)
    }

    #[test]
    fn test_bn254_groth16_verifier_accepts_shared_valid_proof_and_rejects_mutations() {
        let in0 = Fr::from(42u64);
        let in1 = Fr::from(99u64);
        let (vk, seal) = shared_bn254_fixture(in0, in1);

        let verifier = Bn254Groth16Verifier::with_extra_public_inputs(vk, vec![in1]);
        let root = arkhe_bn254_groth16::encode_fr_be(in0);
        let mut anchor = [0u8; 37];
        anchor[..5].copy_from_slice(b"ARKHE");
        anchor[5..37].copy_from_slice(&root);

        // Prova BN254 válida é aceita tanto diretamente quanto via ValidityBridge.
        assert_eq!(verifier.verify(PHASE0_SELECTOR, &seal, &anchor), Ok(true));

        let bridge = ValidityBridge {
            evm_bridge_address: Some([0x22; 20]),
        };
        let scripted = [0xcd; 32];
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &seal,
                    &verifier,
                    &Receipt(scripted)
                )
                .unwrap(),
            scripted
        );

        // Mutação de 1 bit nos bytes da prova falha fechado.
        let mut mutated_seal = seal.clone();
        mutated_seal[4] ^= 0x01;
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &mutated_seal, &anchor),
            Ok(false)
        );
        assert_eq!(
            bridge
                .submit_validity_proof(
                    1,
                    &root,
                    PHASE0_SELECTOR,
                    &mutated_seal,
                    &verifier,
                    &Receipt(scripted),
                )
                .unwrap_err(),
            ChainError::ProofRejected
        );

        // Mutação de 1 bit na raiz de estado (entrada pública) falha fechado.
        let mut mutated_root = root;
        mutated_root[31] ^= 0x01;
        let mut mutated_anchor = anchor;
        mutated_anchor[5..37].copy_from_slice(&mutated_root);
        assert_eq!(
            verifier.verify(PHASE0_SELECTOR, &seal, &mutated_anchor),
            Ok(false)
        );
    }
}
