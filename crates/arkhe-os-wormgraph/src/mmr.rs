use arkhe_os_core::types::ArkheHash;

pub struct MerkleMountainRange {
    pub leaves: Vec<ArkheHash>,
}

impl Default for MerkleMountainRange {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleMountainRange {
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    pub fn append(&mut self, hash: ArkheHash) {
        self.leaves.push(hash);
    }

    pub fn root_hash(&self) -> ArkheHash {
        if self.leaves.is_empty() {
            return ArkheHash::from_bytes(&[]);
        }
        let mut combined = Vec::new();
        for leaf in &self.leaves {
            combined.extend_from_slice(&leaf.0);
        }
        ArkheHash::from_bytes(&combined)
    }
}
