use arkhe_core::Digest32;
pub use arkhe_mmr::{ConsistencyProof, PROFILE_ID};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalMmrWire {
    leaves: Vec<Digest32>,
}

/// Lightweight, deterministic `AKG-MMR-v2` Merkle Mountain Range (MMR) adapter for local mobile storage.
/// Delegates all hashing, right-to-left peak bagging, O(log N) inclusion proofs, and M-to-N
/// consistency proofs to `arkhe-mmr`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(from = "LocalMmrWire")]
pub struct LocalMmr {
    pub leaves: Vec<Digest32>,
    #[serde(skip)]
    core: arkhe_mmr::Mmr,
}

impl PartialEq for LocalMmr {
    fn eq(&self, other: &Self) -> bool {
        self.leaves == other.leaves
    }
}

impl Eq for LocalMmr {}

impl From<LocalMmrWire> for LocalMmr {
    fn from(wire: LocalMmrWire) -> Self {
        let core = Self::rebuild_core(&wire.leaves);
        Self {
            leaves: wire.leaves,
            core,
        }
    }
}

/// Versioned `AKG-MMR-v2` O(log N) inclusion proof.
///
/// The `profile` field MUST equal `"AKG-MMR-v2"`, ensuring verifiers cleanly reject
/// legacy unversioned O(N) or `AKG-MMR-v1` proofs without panicking.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MmrProof {
    pub profile: String,
    pub leaf: Digest32,
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub bagged_peak_hash: Digest32,
    pub siblings: Vec<Digest32>,
    pub directions: Vec<String>,
}

impl MmrProof {
    /// Converts this mobile proof into the canonical `arkhe_mmr::InclusionProof`.
    pub fn to_core_proof(&self) -> arkhe_mmr::InclusionProof {
        arkhe_mmr::InclusionProof {
            profile: self.profile.clone(),
            leaf_index: self.leaf_index as u64,
            total_leaves: self.total_leaves as u64,
            hashes: self.siblings.iter().map(|d| *d.as_bytes()).collect(),
            directions: self.directions.clone(),
        }
    }

    /// Constructs a mobile `MmrProof` from a canonical `arkhe_mmr::InclusionProof`.
    pub fn from_core_proof(
        leaf: Digest32,
        bagged_peak_hash: Digest32,
        proof: &arkhe_mmr::InclusionProof,
    ) -> Self {
        Self {
            profile: proof.profile.clone(),
            leaf,
            leaf_index: proof.leaf_index as usize,
            total_leaves: proof.total_leaves as usize,
            bagged_peak_hash,
            siblings: proof.hashes.iter().copied().map(Digest32::new).collect(),
            directions: proof.directions.clone(),
        }
    }
}

impl LocalMmr {
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            core: arkhe_mmr::Mmr::new(),
        }
    }

    pub fn append_leaf(&mut self, leaf: Digest32) -> usize {
        if self.core.len() != self.leaves.len() {
            self.core = Self::rebuild_core(&self.leaves);
        }
        let index = self.leaves.len();
        self.leaves.push(leaf);
        self.core.append(*leaf.as_bytes());
        index
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    fn rebuild_core(leaves: &[Digest32]) -> arkhe_mmr::Mmr {
        let mut mmr = arkhe_mmr::Mmr::new();
        for leaf in leaves {
            mmr.append(*leaf.as_bytes());
        }
        mmr
    }

    fn with_core<T>(&self, f: impl FnOnce(&arkhe_mmr::Mmr) -> T) -> T {
        if self.core.len() == self.leaves.len() {
            f(&self.core)
        } else {
            let rebuilt = Self::rebuild_core(&self.leaves);
            f(&rebuilt)
        }
    }

    /// Computes the normative `AKG-MMR-v2` bagged root of the MMR.
    pub fn compute_bagged_peak(&self) -> Digest32 {
        self.with_core(|core| Digest32::new(core.root()))
    }

    /// Generates an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index`.
    pub fn generate_inclusion_proof(&self, leaf_index: usize) -> Result<MmrProof, MmrError> {
        if leaf_index >= self.leaves.len() {
            return Err(MmrError::IndexOutOfBounds);
        }

        self.with_core(|core_mmr| {
            let bagged_peak_hash = Digest32::new(core_mmr.root());
            let core_proof = core_mmr
                .generate_proof(leaf_index)
                .map_err(|_| MmrError::IndexOutOfBounds)?;

            Ok(MmrProof::from_core_proof(
                self.leaves[leaf_index],
                bagged_peak_hash,
                &core_proof,
            ))
        })
    }

    /// Generates an O(log N) `AKG-MMR-v2` M-to-N consistency proof for `old_size`.
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.with_core(|core_mmr| {
            core_mmr
                .generate_consistency_proof(old_size)
                .map_err(MmrError::from)
        })
    }

    /// Strictly validates and verifies an `AKG-MMR-v2` inclusion proof for `leaf`.
    /// Returns a typed [`MmrError`] on any malformed/out-of-bounds input and never panics.
    pub fn verify_inclusion_checked(leaf: &Digest32, proof: &MmrProof) -> Result<(), MmrError> {
        if proof.profile != PROFILE_ID {
            return Err(MmrError::InvalidProof(format!(
                "invalid profile '{}', expected '{PROFILE_ID}'",
                proof.profile
            )));
        }
        if proof.leaf != *leaf {
            return Err(MmrError::InvalidProof("leaf digest mismatch".to_string()));
        }
        if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves {
            return Err(MmrError::IndexOutOfBounds);
        }
        if proof.siblings.len() > arkhe_mmr::MAX_INCLUSION_PROOF_HASHES
            || proof.directions.len() > arkhe_mmr::MAX_INCLUSION_PROOF_HASHES
            || proof.siblings.len() != proof.directions.len()
        {
            return Err(MmrError::InvalidProof(
                "malformed or oversized proof shape".to_string(),
            ));
        }
        let core_proof = proof.to_core_proof();
        arkhe_mmr::verify_inclusion_proof_checked(
            leaf.as_bytes(),
            &core_proof,
            proof.bagged_peak_hash.as_bytes(),
        )
        .map_err(MmrError::from)
    }

    /// Verifies an `AKG-MMR-v2` inclusion proof for `leaf`. Never panics on untrusted input.
    pub fn verify_inclusion(leaf: &Digest32, proof: &MmrProof) -> bool {
        Self::verify_inclusion_checked(leaf, proof).is_ok()
    }

    /// Verifies an `AKG-MMR-v2` M-to-N consistency proof between `old_root` and `new_root`.
    /// Never panics on untrusted input.
    pub fn verify_consistency(
        old_root: &Digest32,
        new_root: &Digest32,
        proof: &ConsistencyProof,
    ) -> Result<(), MmrError> {
        arkhe_mmr::verify_consistency_proof_checked(old_root.as_bytes(), new_root.as_bytes(), proof)
            .map_err(MmrError::from)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum MmrError {
    #[error("Índice de folha fora dos limites no MMR")]
    IndexOutOfBounds,
    #[error("Prova MMR inválida: {0}")]
    InvalidProof(String),
}

impl From<arkhe_mmr::MmrError> for MmrError {
    fn from(err: arkhe_mmr::MmrError) -> Self {
        match err {
            arkhe_mmr::MmrError::IndexOutOfBounds { .. } => Self::IndexOutOfBounds,
            other => Self::InvalidProof(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mmr_append_and_proof() {
        let mut mmr = LocalMmr::new();
        let l0 = arkhe_core::hash_blake3(b"leaf0");
        let l1 = arkhe_core::hash_blake3(b"leaf1");
        mmr.append_leaf(l0);
        mmr.append_leaf(l1);

        let proof0 = mmr.generate_inclusion_proof(0).unwrap();
        assert_eq!(proof0.profile, PROFILE_ID);
        assert_eq!(proof0.siblings.len(), 1);
        assert!(LocalMmr::verify_inclusion(&l0, &proof0));
        assert!(!LocalMmr::verify_inclusion(
            &arkhe_core::hash_blake3(b"tampered"),
            &proof0
        ));
    }

    #[test]
    fn test_matches_golden_vector_mmr_007_and_is_ologn() {
        let mut mmr = LocalMmr::new();
        let mut root_3 = Digest32::ZERO;
        for i in 1u8..=7 {
            let mut b = [0u8; 32];
            b[31] = i;
            mmr.append_leaf(Digest32::new(b));
            if i == 3 {
                root_3 = mmr.compute_bagged_peak();
            }
        }
        assert_eq!(
            mmr.compute_bagged_peak().to_hex(),
            "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe"
        );

        let proof = mmr.generate_inclusion_proof(2).unwrap();
        assert_eq!(proof.siblings.len(), 4);
        assert_eq!(
            proof.directions,
            vec!["right", "left", "bag_peak_1", "bag_peak_2"]
        );
        assert!(LocalMmr::verify_inclusion(&mmr.leaves[2], &proof));

        // Consistency proof from 3 -> 7
        let cons = mmr.generate_consistency_proof(3).unwrap();
        assert_eq!(cons.profile, PROFILE_ID);
        assert!(LocalMmr::verify_consistency(&root_3, &mmr.compute_bagged_peak(), &cons).is_ok());

        // Legacy / wrong profile is rejected
        let mut bad_profile = proof.clone();
        bad_profile.profile = "AKG-MMR-v1".to_string();
        assert!(!LocalMmr::verify_inclusion(&mmr.leaves[2], &bad_profile));

        // Out-of-bounds leaf_index and oversized siblings never panic
        let mut forged_idx = proof.clone();
        forged_idx.leaf_index = usize::MAX;
        assert_eq!(
            LocalMmr::verify_inclusion_checked(&mmr.leaves[2], &forged_idx),
            Err(MmrError::IndexOutOfBounds)
        );

        let mut oversized = proof.clone();
        oversized.siblings = vec![Digest32::ZERO; 500];
        oversized.directions = vec!["right".to_string(); 500];
        assert!(LocalMmr::verify_inclusion_checked(&mmr.leaves[2], &oversized).is_err());

        // Unversioned legacy JSON fails deserialization cleanly
        let legacy_json = r#"{"leaf_index":0,"total_leaves":2,"bagged_peak_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"siblings":[]}"#;
        assert!(serde_json::from_str::<MmrProof>(legacy_json).is_err());
    }

    #[test]
    fn test_local_mmr_incremental_matches_core_and_rejects_unknown_fields() {
        use crate::checkpoint::{CheckpointTrustRoot, SealedCheckpoint};
        use arkhe_crypto::MlDsa65KeyPair;
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;

        let mut local = LocalMmr::new();
        let mut core = arkhe_mmr::Mmr::new();
        let mut historical_roots = Vec::with_capacity(258);
        historical_roots.push(local.compute_bagged_peak());
        assert_eq!(local.compute_bagged_peak(), Digest32::new(core.root()));

        for n in 1usize..=257 {
            let leaf = arkhe_core::hash_blake3(format!("mmr-leaf-{n}").as_bytes());
            let local_idx = local.append_leaf(leaf);
            let core_idx = core.append(*leaf.as_bytes()) as usize;
            assert_eq!(local_idx, core_idx);

            let local_root = local.compute_bagged_peak();
            let core_root = Digest32::new(core.root());
            assert_eq!(local_root, core_root, "divergência de raiz em N={n}");
            historical_roots.push(local_root);

            // Verifica provas de inclusão nos limites (início, meio e fim)
            for idx in [0usize, n / 2, n - 1] {
                let proof = local
                    .generate_inclusion_proof(idx)
                    .expect("prova de inclusão deve ser gerada");
                let core_proof = core
                    .generate_proof(idx)
                    .expect("prova core deve ser gerada");
                assert_eq!(proof.to_core_proof(), core_proof);
                assert!(LocalMmr::verify_inclusion(&local.leaves[idx], &proof));
            }

            // Verifica prova de consistência em fronteiras relevantes
            for old_size in [1usize, n / 2, n] {
                let cons = local
                    .generate_consistency_proof(old_size)
                    .expect("prova de consistência deve ser gerada");
                let core_cons = core
                    .generate_consistency_proof(old_size)
                    .expect("prova de consistência core deve ser gerada");
                assert_eq!(cons, core_cons);
                assert!(LocalMmr::verify_consistency(
                    &historical_roots[old_size],
                    &local_root,
                    &cons
                )
                .is_ok());
            }
        }

        // Roundtrip serde preserva raiz, provas e appends subsequentes
        let serialized = serde_json::to_string(&local).expect("serializar LocalMmr");
        let mut restored: LocalMmr =
            serde_json::from_str(&serialized).expect("desserializar LocalMmr");
        assert_eq!(restored, local);
        assert_eq!(restored.compute_bagged_peak(), local.compute_bagged_peak());
        let extra_leaf = arkhe_core::hash_blake3(b"mmr-leaf-258");
        restored.append_leaf(extra_leaf);
        core.append(*extra_leaf.as_bytes());
        assert_eq!(restored.compute_bagged_peak(), Digest32::new(core.root()));
        let proof_last = restored
            .generate_inclusion_proof(restored.len() - 1)
            .expect("prova após desserialização");
        assert!(LocalMmr::verify_inclusion(&extra_leaf, &proof_last));

        // F0.1: MmrProof deve rejeitar campos desconhecidos
        let mut proof_json = serde_json::to_value(&proof_last).expect("serializar MmrProof");
        proof_json
            .as_object_mut()
            .expect("objeto JSON")
            .insert("unexpected_field".to_string(), serde_json::json!(true));
        assert!(
            serde_json::from_value::<MmrProof>(proof_json).is_err(),
            "MmrProof deve rejeitar campos desconhecidos (F0.1)"
        );

        // F0.1: CheckpointTrustRoot e SealedCheckpoint devem rejeitar campos desconhecidos
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let trust_root = CheckpointTrustRoot {
            trusted_strongbox_pqc_keys: vec![pqc_key.public.clone()],
            trusted_tee_ed25519_keys: vec![ed_key.verifying_key().to_bytes()],
        };
        let mut trust_root_json =
            serde_json::to_value(&trust_root).expect("serializar CheckpointTrustRoot");
        trust_root_json
            .as_object_mut()
            .expect("objeto JSON")
            .insert("unexpected_field".to_string(), serde_json::json!("forged"));
        assert!(
            serde_json::from_value::<CheckpointTrustRoot>(trust_root_json).is_err(),
            "CheckpointTrustRoot deve rejeitar campos desconhecidos (F0.1)"
        );

        let checkpoint =
            SealedCheckpoint::create_and_seal(1, &restored, 1770000000, &pqc_key, &ed_key);
        let mut cp_json = serde_json::to_value(&checkpoint).expect("serializar SealedCheckpoint");
        cp_json
            .as_object_mut()
            .expect("objeto JSON")
            .insert("unexpected_field".to_string(), serde_json::json!(123));
        assert!(
            serde_json::from_value::<SealedCheckpoint>(cp_json).is_err(),
            "SealedCheckpoint deve rejeitar campos desconhecidos (F0.1)"
        );
    }
}
