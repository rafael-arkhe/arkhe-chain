pub struct ZkProof {
    pub proof_bytes: Vec<u8>,
}

impl ZkProof {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { proof_bytes: bytes }
    }

    pub fn verify(&self) -> bool {
        !self.proof_bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zk_proof_verify() {
        let proof = ZkProof::new(vec![1, 2, 3]);
        assert!(proof.verify());
    }
}
