//! PoC **Zero-Knowledge (F4 Parcial — `I-ABIN-28`)** em Rust puro usando
//! **compromissos de Pedersen + provas Σ (Fiat-Shamir)** sobre `curve25519-dalek` (sem *trusted setup*).
//!
//! - **`I-ABIN-06a` (`LegalBasisKnowledgeProof`):** prova em conhecimento zero da posse de uma
//!   abertura válida `(s, r)` para o compromisso `C = s*G + r*H` (sem revelar `legal_basis_ref`).
//!   **Aviso `I08`:** prova apenas posse/presença do compromisso, *não* validade jurídica material.
//! - **`I-ABIN-16` (`HitlDensityBoundProof`):** prova de intervalo em conhecimento zero de que
//!   `0 <= hitl_count <= k_max` (diferença `d = k_max - hitl_count` decomposta em 8 bits com
//!   provas OR Σ reais de que cada bit `b_i ∈ {0, 1}`), sem revelar `hitl_count`.
//!   Suporta `k_max <= 255`.

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use sha2::{Digest, Sha512};

const BIT_WIDTH: usize = 8; // d = k_max - hitl_count em [0, 255]

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkpError {
    EmptySecret,
    InvalidCommitment,
    DensityExceedsLimit { hitl_count: u64, k_max: u64 },
    RangeOverflow,
    RandomnessFailed,
    VerificationFailed,
}

/// Gerador independente `H` via hash-to-group determinístico (nada-na-manga).
fn generator_h() -> EdwardsPoint {
    let mut h = Sha512::new();
    h.update(b"SADI-ABIN-V5-PEDERSEN-H");
    let digest: [u8; 64] = h.finalize().into();
    let s = Scalar::from_bytes_mod_order_wide(&digest);
    s * ED25519_BASEPOINT_POINT
}

fn pedersen_commit(value: Scalar, blinding: Scalar) -> EdwardsPoint {
    let g = ED25519_BASEPOINT_POINT;
    let h = generator_h();
    value * g + blinding * h
}

fn random_scalar() -> Result<Scalar, ZkpError> {
    let mut bytes = [0u8; 64];
    getrandom::fill(&mut bytes).map_err(|_| ZkpError::RandomnessFailed)?;
    Ok(Scalar::from_bytes_mod_order_wide(&bytes))
}

fn hash_to_scalar(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new();
    h.update(domain);
    for p in parts {
        h.update((*p).len().to_be_bytes());
        h.update(p);
    }
    let digest: [u8; 64] = h.finalize().into();
    Scalar::from_bytes_mod_order_wide(&digest)
}

/// Prova Σ de conhecimento da abertura de `C = s*G + r*H` (`I-ABIN-06a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalBasisKnowledgeProof {
    pub commitment: CompressedEdwardsY,
    pub r_point: CompressedEdwardsY,
    pub z_s: Scalar,
    pub z_r: Scalar,
}

impl LegalBasisKnowledgeProof {
    pub fn prove(legal_basis_ref_bytes: &[u8]) -> Result<Self, ZkpError> {
        if legal_basis_ref_bytes.is_empty() {
            return Err(ZkpError::EmptySecret);
        }
        let s = hash_to_scalar(b"SADI-ABIN-06A-SECRET", &[legal_basis_ref_bytes]);
        let r = random_scalar()?;
        let commitment = pedersen_commit(s, r).compress();

        let k_s = random_scalar()?;
        let k_r = random_scalar()?;
        let r_point = pedersen_commit(k_s, k_r).compress();

        let c = hash_to_scalar(
            b"SADI-ABIN-06A-CHALLENGE",
            &[commitment.as_bytes(), r_point.as_bytes()],
        );
        let z_s = k_s + c * s;
        let z_r = k_r + c * r;

        Ok(Self {
            commitment,
            r_point,
            z_s,
            z_r,
        })
    }

    pub fn verify(&self) -> Result<(), ZkpError> {
        let c_pt = self
            .commitment
            .decompress()
            .ok_or(ZkpError::InvalidCommitment)?;
        let r_pt = self
            .r_point
            .decompress()
            .ok_or(ZkpError::InvalidCommitment)?;
        let c = hash_to_scalar(
            b"SADI-ABIN-06A-CHALLENGE",
            &[self.commitment.as_bytes(), self.r_point.as_bytes()],
        );
        let lhs = pedersen_commit(self.z_s, self.z_r);
        let rhs = r_pt + c * c_pt;
        if lhs == rhs {
            Ok(())
        } else {
            Err(ZkpError::VerificationFailed)
        }
    }
}

/// Prova Σ OR de que o compromisso `C = b*G + r*H` esconde um bit `b ∈ {0, 1}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitProof {
    pub commitment: CompressedEdwardsY,
    pub a0: CompressedEdwardsY,
    pub a1: CompressedEdwardsY,
    pub e0: Scalar,
    pub e1: Scalar,
    pub z0: Scalar,
    pub z1: Scalar,
}

impl BitProof {
    fn prove(bit: u8, r: Scalar) -> Result<(Self, Scalar), ZkpError> {
        let g = ED25519_BASEPOINT_POINT;
        let h = generator_h();
        let b_scalar = Scalar::from(bit as u64);
        let c_pt = pedersen_commit(b_scalar, r);
        let commitment = c_pt.compress();

        if bit == 0 {
            // Simula ramo 1, prova real ramo 0
            let e1 = random_scalar()?;
            let z1 = random_scalar()?;
            let a1 = (z1 * h - e1 * (c_pt - g)).compress();

            let k0 = random_scalar()?;
            let a0 = (k0 * h).compress();

            let e = hash_to_scalar(
                b"SADI-ABIN-16-BIT",
                &[commitment.as_bytes(), a0.as_bytes(), a1.as_bytes()],
            );
            let e0 = e - e1;
            let z0 = k0 + e0 * r;
            Ok((
                Self {
                    commitment,
                    a0,
                    a1,
                    e0,
                    e1,
                    z0,
                    z1,
                },
                r,
            ))
        } else {
            // Simula ramo 0, prova real ramo 1
            let e0 = random_scalar()?;
            let z0 = random_scalar()?;
            let a0 = (z0 * h - e0 * c_pt).compress();

            let k1 = random_scalar()?;
            let a1 = (k1 * h).compress();

            let e = hash_to_scalar(
                b"SADI-ABIN-16-BIT",
                &[commitment.as_bytes(), a0.as_bytes(), a1.as_bytes()],
            );
            let e1 = e - e0;
            let z1 = k1 + e1 * r;
            Ok((
                Self {
                    commitment,
                    a0,
                    a1,
                    e0,
                    e1,
                    z0,
                    z1,
                },
                r,
            ))
        }
    }

    fn verify(&self) -> Result<(), ZkpError> {
        let g = ED25519_BASEPOINT_POINT;
        let h = generator_h();
        let c_pt = self
            .commitment
            .decompress()
            .ok_or(ZkpError::InvalidCommitment)?;
        let a0 = self.a0.decompress().ok_or(ZkpError::InvalidCommitment)?;
        let a1 = self.a1.decompress().ok_or(ZkpError::InvalidCommitment)?;

        let e = hash_to_scalar(
            b"SADI-ABIN-16-BIT",
            &[self.commitment.as_bytes(), self.a0.as_bytes(), self.a1.as_bytes()],
        );
        if self.e0 + self.e1 != e {
            return Err(ZkpError::VerificationFailed);
        }
        if self.z0 * h != a0 + self.e0 * c_pt {
            return Err(ZkpError::VerificationFailed);
        }
        if self.z1 * h != a1 + self.e1 * (c_pt - g) {
            return Err(ZkpError::VerificationFailed);
        }
        Ok(())
    }
}

/// Prova em conhecimento zero de que `0 <= hitl_count <= k_max` (`I-ABIN-16`), sem revelar `hitl_count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitlDensityBoundProof {
    pub count_commitment: CompressedEdwardsY,
    pub k_max: u64,
    pub bit_proofs: Vec<BitProof>,
}

impl HitlDensityBoundProof {
    pub fn prove(hitl_count: u64, k_max: u64) -> Result<Self, ZkpError> {
        if hitl_count > k_max {
            return Err(ZkpError::DensityExceedsLimit { hitl_count, k_max });
        }
        let diff = k_max - hitl_count;
        if diff >= (1u64 << BIT_WIDTH) {
            return Err(ZkpError::RangeOverflow);
        }

        let mut bit_proofs = Vec::with_capacity(BIT_WIDTH);
        let mut r_diff = Scalar::ZERO;
        let mut pow2 = Scalar::ONE;
        for i in 0..BIT_WIDTH {
            let bit = ((diff >> i) & 1) as u8;
            let r_i = random_scalar()?;
            let (bp, _) = BitProof::prove(bit, r_i)?;
            r_diff += pow2 * r_i;
            pow2 += pow2;
            bit_proofs.push(bp);
        }

        // count_commitment = k_max * G - diff_commitment => r_count = -r_diff
        let count_commitment = pedersen_commit(Scalar::from(hitl_count), -r_diff).compress();
        Ok(Self {
            count_commitment,
            k_max,
            bit_proofs,
        })
    }

    pub fn verify(&self) -> Result<(), ZkpError> {
        if self.bit_proofs.len() != BIT_WIDTH {
            return Err(ZkpError::VerificationFailed);
        }
        let mut diff_commit = EdwardsPoint::default();
        let mut pow2 = Scalar::ONE;
        for bp in &self.bit_proofs {
            bp.verify()?;
            let pt = bp
                .commitment
                .decompress()
                .ok_or(ZkpError::InvalidCommitment)?;
            diff_commit += pow2 * pt;
            pow2 += pow2;
        }
        let count_pt = self
            .count_commitment
            .decompress()
            .ok_or(ZkpError::InvalidCommitment)?;
        let expected_k = Scalar::from(self.k_max) * ED25519_BASEPOINT_POINT;
        if count_pt + diff_commit == expected_k {
            Ok(())
        } else {
            Err(ZkpError::VerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_legal_basis_zkp_prove_and_verify() {
        let proof = LegalBasisKnowledgeProof::prove(b"Lei 9.883/1999 art. 4").unwrap();
        proof.verify().expect("valid NIZK proof must verify");

        let mut tampered = proof.clone();
        tampered.z_s += Scalar::ONE;
        assert_eq!(tampered.verify(), Err(ZkpError::VerificationFailed));
    }

    #[test]
    fn test_hitl_density_zkp_within_limit() {
        let proof = HitlDensityBoundProof::prove(3, 5).unwrap();
        proof.verify().expect("3 <= 5 must verify in zero knowledge");
    }

    #[test]
    fn test_hitl_density_zkp_exceeds_limit() {
        assert_eq!(
            HitlDensityBoundProof::prove(6, 5),
            Err(ZkpError::DensityExceedsLimit {
                hitl_count: 6,
                k_max: 5
            })
        );
    }

    #[test]
    fn test_hitl_density_zkp_tampered_rejected() {
        let mut proof = HitlDensityBoundProof::prove(4, 5).unwrap();
        proof.k_max = 3; // tentar forjar teto menor sem refazer prova
        assert_eq!(proof.verify(), Err(ZkpError::VerificationFailed));
    }
}
