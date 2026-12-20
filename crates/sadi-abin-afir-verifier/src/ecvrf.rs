//! Implementação **RFC 9381 `ECVRF-EDWARDS25519-SHA512-TAI`** (suite `0x03`)
//! para seleção pública verificável de *spot checks* (`I-ABIN-06c`, `I-ABIN-33`).
//!
//! Usa `curve25519-dalek` e `sha2` (já presentes no workspace).
//! **Nota:** os *spot checks* são executados após o fechamento do lote e publicação do `STH`
//! (`alpha = STH_hash || epoch`), impedindo previsão ou escolha seletiva da amostra.

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use sha2::{Digest, Sha256, Sha512};

const SUITE_STRING: u8 = 0x03; // ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381 §5.5)
const PROOF_LEN: usize = 80; // 32 (Gamma) + 16 (c) + 32 (s)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcvrfProof {
    pub gamma: CompressedEdwardsY,
    pub c_bytes: [u8; 16],
    pub s: Scalar,
}

impl EcvrfProof {
    pub fn to_bytes(&self) -> [u8; PROOF_LEN] {
        let mut out = [0u8; PROOF_LEN];
        out[0..32].copy_from_slice(self.gamma.as_bytes());
        out[32..48].copy_from_slice(&self.c_bytes);
        out[48..80].copy_from_slice(self.s.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EcvrfError> {
        if bytes.len() != PROOF_LEN {
            return Err(EcvrfError::InvalidProofLength);
        }
        let gamma_bytes: [u8; 32] = bytes[0..32].try_into().unwrap();
        let c_bytes: [u8; 16] = bytes[32..48].try_into().unwrap();
        let s_bytes: [u8; 32] = bytes[48..80].try_into().unwrap();
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes))
            .ok_or(EcvrfError::InvalidScalarEncoding)?;
        Ok(Self {
            gamma: CompressedEdwardsY(gamma_bytes),
            c_bytes,
            s,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcvrfError {
    InvalidProofLength,
    InvalidPublicKey,
    InvalidGammaPoint,
    InvalidScalarEncoding,
    HashToCurveFailed,
    VerificationFailed,
}

#[derive(Clone)]
pub struct EcvrfKeypair {
    secret_scalar: Scalar,
    nonce_prefix: [u8; 32],
    pub public_key: CompressedEdwardsY,
}

impl EcvrfKeypair {
    /// Deriva o par de chaves conforme RFC 8032 / RFC 9381 a partir de seed de 32 bytes.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let h = Sha512::digest(seed);
        let mut clamped = [0u8; 32];
        clamped.copy_from_slice(&h[0..32]);
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;

        let mut nonce_prefix = [0u8; 32];
        nonce_prefix.copy_from_slice(&h[32..64]);

        let secret_scalar = Scalar::from_bytes_mod_order(clamped);
        let public_key = (ED25519_BASEPOINT_TABLE * &secret_scalar).compress();
        Self {
            secret_scalar,
            nonce_prefix,
            public_key,
        }
    }

    /// Gera `(beta, proof)` conforme RFC 9381 §5.1 (com nonce determinístico RFC 8032).
    pub fn prove(&self, alpha: &[u8]) -> Result<([u8; 64], EcvrfProof), EcvrfError> {
        let h_point = hash_to_curve_tai(&self.public_key, alpha)?;
        let h_bytes = h_point.compress().to_bytes();

        // Gamma = x * H
        let gamma_point = self.secret_scalar * h_point;
        let gamma = gamma_point.compress();

        // k = ECVRF_nonce_generation_RFC8032(SK, h_string)
        let k = generate_nonce(&self.nonce_prefix, &h_bytes);

        // U = k * G, V = k * H
        let u_point = ED25519_BASEPOINT_TABLE * &k;
        let v_point = k * h_point;

        // c = ECVRF_challenge_generation(Y, H, Gamma, U, V)
        let c_bytes = generate_challenge(
            &self.public_key,
            &h_point.compress(),
            &gamma,
            &u_point.compress(),
            &v_point.compress(),
        );
        let c = challenge_to_scalar(&c_bytes);

        // s = (k + c * x) mod q
        let s = k + c * self.secret_scalar;

        let proof = EcvrfProof { gamma, c_bytes, s };
        let beta = proof_to_hash(&gamma_point)?;
        Ok((beta, proof))
    }
}

/// Verifica `(alpha, proof)` sob `public_key` conforme RFC 9381 §5.3 e retorna `beta`.
pub fn verify_ecvrf(
    public_key: &CompressedEdwardsY,
    alpha: &[u8],
    proof: &EcvrfProof,
) -> Result<[u8; 64], EcvrfError> {
    let y_point = public_key.decompress().ok_or(EcvrfError::InvalidPublicKey)?;
    if y_point.is_small_order() {
        return Err(EcvrfError::InvalidPublicKey);
    }
    let gamma_point = proof
        .gamma
        .decompress()
        .ok_or(EcvrfError::InvalidGammaPoint)?;

    let h_point = hash_to_curve_tai(public_key, alpha)?;
    let c = challenge_to_scalar(&proof.c_bytes);

    // U = s * G - c * Y
    let u_point = (ED25519_BASEPOINT_TABLE * &proof.s) - (c * y_point);
    // V = s * H - c * Gamma
    let v_point = (proof.s * h_point) - (c * gamma_point);

    let c_prime = generate_challenge(
        public_key,
        &h_point.compress(),
        &proof.gamma,
        &u_point.compress(),
        &v_point.compress(),
    );

    if proof.c_bytes != c_prime {
        return Err(EcvrfError::VerificationFailed);
    }

    proof_to_hash(&gamma_point)
}

/// Deriva `count` índices determinísticos no intervalo `[0, total)` a partir de `beta`
/// usando expansão SHA-256 com domínio/contador (suporta qualquer `count`).
pub fn generate_spot_check_indices(beta: &[u8], count: usize, total: usize) -> Vec<usize> {
    if total == 0 || count == 0 {
        return Vec::new();
    }
    let mut indices = Vec::with_capacity(count);
    for counter in 0u64..count as u64 {
        let mut hasher = Sha256::new();
        hasher.update(b"SADI-ABIN-SPOT-CHECK-V5");
        hasher.update(beta);
        hasher.update(counter.to_be_bytes());
        let digest = hasher.finalize();
        let val = u64::from_be_bytes(digest[0..8].try_into().unwrap());
        indices.push((val as usize) % total);
    }
    indices
}

fn hash_to_curve_tai(
    public_key: &CompressedEdwardsY,
    alpha: &[u8],
) -> Result<EdwardsPoint, EcvrfError> {
    let front: u8 = 0x01;
    let back: u8 = 0x00;
    for ctr in 0u8..=255 {
        let mut hasher = Sha512::new();
        hasher.update([SUITE_STRING, front]);
        hasher.update(public_key.as_bytes());
        hasher.update(alpha);
        hasher.update([ctr, back]);
        let digest = hasher.finalize();
        let mut candidate = [0u8; 32];
        candidate.copy_from_slice(&digest[0..32]);
        if let Some(pt) = CompressedEdwardsY(candidate).decompress() {
            let h = pt.mul_by_cofactor();
            if !h.is_small_order() {
                return Ok(h);
            }
        }
    }
    Err(EcvrfError::HashToCurveFailed)
}

fn generate_nonce(nonce_prefix: &[u8; 32], h_bytes: &[u8; 32]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(nonce_prefix);
    hasher.update(h_bytes);
    let digest: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&digest)
}

fn generate_challenge(
    y: &CompressedEdwardsY,
    h: &CompressedEdwardsY,
    gamma: &CompressedEdwardsY,
    u: &CompressedEdwardsY,
    v: &CompressedEdwardsY,
) -> [u8; 16] {
    let mut hasher = Sha512::new();
    hasher.update([SUITE_STRING, 0x02]);
    hasher.update(y.as_bytes());
    hasher.update(h.as_bytes());
    hasher.update(gamma.as_bytes());
    hasher.update(u.as_bytes());
    hasher.update(v.as_bytes());
    hasher.update([0x00]);
    let digest = hasher.finalize();
    let mut c = [0u8; 16];
    c.copy_from_slice(&digest[0..16]);
    c
}

fn challenge_to_scalar(c_bytes: &[u8; 16]) -> Scalar {
    let mut wide = [0u8; 32];
    wide[0..16].copy_from_slice(c_bytes);
    Scalar::from_bytes_mod_order(wide)
}

fn proof_to_hash(gamma: &EdwardsPoint) -> Result<[u8; 64], EcvrfError> {
    let mut hasher = Sha512::new();
    hasher.update([SUITE_STRING, 0x03]);
    hasher.update(gamma.mul_by_cofactor().compress().as_bytes());
    hasher.update([0x00]);
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ecvrf_prove_and_verify() {
        let kp = EcvrfKeypair::from_seed(&[1u8; 32]);
        let alpha = b"STH_hash:2026-12-20T00:00:00Z";
        let (beta, proof) = kp.prove(alpha).expect("prove must succeed");
        let verified_beta = verify_ecvrf(&kp.public_key, alpha, &proof).expect("verify must pass");
        assert_eq!(beta, verified_beta);

        // Round-trip de serialização (80 bytes — RFC 9381)
        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), 80);
        let decoded = EcvrfProof::from_bytes(&bytes).expect("decode must pass");
        assert_eq!(decoded, proof);
    }

    #[test]
    fn test_ecvrf_wrong_alpha_rejected() {
        let kp = EcvrfKeypair::from_seed(&[1u8; 32]);
        let (_, proof) = kp.prove(b"STH_hash:epoch-1").unwrap();
        assert_eq!(
            verify_ecvrf(&kp.public_key, b"STH_hash:epoch-2", &proof),
            Err(EcvrfError::VerificationFailed)
        );
    }

    #[test]
    fn test_ecvrf_wrong_public_key_rejected() {
        let kp1 = EcvrfKeypair::from_seed(&[1u8; 32]);
        let kp2 = EcvrfKeypair::from_seed(&[2u8; 32]);
        let alpha = b"STH_hash:epoch-1";
        let (_, proof) = kp1.prove(alpha).unwrap();
        assert_eq!(
            verify_ecvrf(&kp2.public_key, alpha, &proof),
            Err(EcvrfError::VerificationFailed)
        );
    }

    #[test]
    fn test_spot_check_indices_deterministic() {
        let beta = [42u8; 64];
        let a = generate_spot_check_indices(&beta, 25, 1000);
        let b = generate_spot_check_indices(&beta, 25, 1000);
        assert_eq!(a, b);
        assert_eq!(a.len(), 25);
    }

    #[test]
    fn test_spot_check_indices_in_range() {
        let beta = [7u8; 64];
        let indices = generate_spot_check_indices(&beta, 100, 1000);
        assert_eq!(indices.len(), 100);
        assert!(indices.iter().all(|&idx| idx < 1000));
    }
}
