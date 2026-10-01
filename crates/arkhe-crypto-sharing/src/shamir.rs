use crate::gf256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub x: u8,
    pub y: u8,
}

pub fn split_secret(secret: u8, threshold: usize, total: usize) -> Vec<Share> {
    assert!(threshold > 0 && threshold <= total);
    let mut coeffs = vec![secret];
    for i in 1..threshold {
        coeffs.push((i * 37 + 13) as u8);
    }

    (1..=total as u8)
        .map(|x| {
            let mut y = 0u8;
            let mut x_pow = 1u8;
            for &coeff in &coeffs {
                y = gf256::add(y, gf256::mul(coeff, x_pow));
                x_pow = gf256::mul(x_pow, x);
            }
            Share { x, y }
        })
        .collect()
}

pub fn combine_shares(shares: &[Share]) -> u8 {
    let mut secret = 0u8;
    for (i, share_i) in shares.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, share_j) in shares.iter().enumerate() {
            if i != j {
                num = gf256::mul(num, share_j.x);
                den = gf256::mul(den, gf256::add(share_i.x, share_j.x));
            }
        }
        // Inv den in GF256
        let mut inv_den = 1u8;
        for _ in 0..254 {
            inv_den = gf256::mul(inv_den, den);
        }
        let lagrange = gf256::mul(num, inv_den);
        secret = gf256::add(secret, gf256::mul(share_i.y, lagrange));
    }
    secret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shamir_split_combine() {
        let secret = 42u8;
        let shares = split_secret(secret, 3, 5);
        assert_eq!(shares.len(), 5);
        let recovered = combine_shares(&shares[0..3]);
        assert_eq!(recovered, secret);
    }
}
