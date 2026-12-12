pub struct ZkProof {
    pub proof_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZkVerdict {
    Valid,
    Invalid,
    /// Bytes are present, but no verifying key or public inputs were bound.
    Unbound,
}

impl ZkProof {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { proof_bytes: bytes }
    }

    pub fn verdict(&self) -> ZkVerdict {
        if self.proof_bytes.is_empty() {
            ZkVerdict::Invalid
        } else {
            ZkVerdict::Unbound
        }
    }

    pub fn verify(&self) -> bool {
        self.verdict() == ZkVerdict::Valid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zk_proof_verify() {
        let proof = ZkProof::new(vec![1, 2, 3]);
        assert_eq!(proof.verdict(), ZkVerdict::Unbound);
        assert!(!proof.verify());
        assert_eq!(ZkProof::new(vec![]).verdict(), ZkVerdict::Invalid);
    }
}
