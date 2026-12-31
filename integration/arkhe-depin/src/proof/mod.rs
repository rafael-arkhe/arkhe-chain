use crate::{adapters::validate_native_receipt, types::AttestedReceipt, Error};
#[cfg(any(test, feature = "synthetic-adapters"))]
use crate::{adapters::validate_native_receipt_with_guard, ProductionGuard};
use arkhe_core::Digest32;
use arkhe_verify_core::mmr::{
    verify_inclusion_proof_bytes_checked, InclusionProof, Mmr as CoreMmr,
};
use serde::{Deserialize, Serialize};

/// Raiz e contagem de folhas devem ser obtidas por canal confiável independente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub root: [u8; 32],
    pub leaf_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableInclusionProof {
    pub checkpoint: Checkpoint,
    pub proof: InclusionProof,
}

/// Construtor em memória usando o perfil normativo `AKG-MMR-v2`.
#[derive(Default)]
pub struct Mmr {
    leaves: Vec<Vec<u8>>,
}
impl Mmr {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn checkpoint(&self) -> Result<Checkpoint, Error> {
        if self.leaves.is_empty() {
            return Err(Error::Mmr("empty MMR".into()));
        }
        let root = CoreMmr::from_raw_leaves(&self.leaves).root();
        Ok(Checkpoint {
            root,
            leaf_count: self.leaves.len(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeProof {
    pub attested: AttestedReceipt,
    pub mmr_leaf: Digest32,
    pub inclusion_proof: PortableInclusionProof,
}

fn commitment(attested: &AttestedReceipt) -> Result<Digest32, Error> {
    validate_native_receipt(&attested.receipt)?;
    commitment_digest(attested)
}

#[cfg(any(test, feature = "synthetic-adapters"))]
fn commitment_with_guard(
    attested: &AttestedReceipt,
    guard: &ProductionGuard,
) -> Result<Digest32, Error> {
    validate_native_receipt_with_guard(&attested.receipt, guard)?;
    commitment_digest(attested)
}

fn commitment_digest(attested: &AttestedReceipt) -> Result<Digest32, Error> {
    // JSON tipado compromete todos os metadados do recibo e a presença/ausência de hardware.
    Ok(Digest32::blake3(
        b"ARKHE/DEPIN/COMPOSITE/v1",
        &serde_json::to_vec(attested)?,
    ))
}

impl CompositeProof {
    pub fn anchor(attested: &AttestedReceipt, mmr: &mut Mmr) -> Result<Self, Error> {
        let leaf = commitment(attested)?;
        Self::anchor_leaf(attested, leaf, mmr)
    }

    /// Ancora sob um `ProductionGuard` explícito (restrito a testes / `synthetic-adapters`).
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn anchor_with_guard(
        attested: &AttestedReceipt,
        mmr: &mut Mmr,
        guard: &ProductionGuard,
    ) -> Result<Self, Error> {
        let leaf = commitment_with_guard(attested, guard)?;
        Self::anchor_leaf(attested, leaf, mmr)
    }

    fn anchor_leaf(
        attested: &AttestedReceipt,
        leaf: Digest32,
        mmr: &mut Mmr,
    ) -> Result<Self, Error> {
        let index = mmr.leaves.len();
        mmr.leaves.push(leaf.0.to_vec());
        let core_mmr = CoreMmr::from_raw_leaves(&mmr.leaves);
        let root = core_mmr.root();
        let proof = match core_mmr.generate_proof(index) {
            Ok(proof) => proof,
            Err(error) => {
                mmr.leaves.pop();
                return Err(Error::Mmr(error.to_string()));
            }
        };
        Ok(Self {
            attested: attested.clone(),
            mmr_leaf: leaf,
            inclusion_proof: PortableInclusionProof {
                checkpoint: Checkpoint {
                    root,
                    leaf_count: mmr.leaves.len(),
                },
                proof,
            },
        })
    }

    /// Verifica apenas integridade e inclusão `AKG-MMR-v2`; assinaturas de provedor e alegações TEE permanecem não verificadas.
    pub fn verify(&self, trusted: &Checkpoint) -> Result<(), Error> {
        let expected_leaf = commitment(&self.attested)?;
        self.verify_leaf(expected_leaf, trusted)
    }

    /// Verifica sob um `ProductionGuard` explícito (restrito a testes / `synthetic-adapters`).
    #[cfg(any(test, feature = "synthetic-adapters"))]
    pub fn verify_with_guard(
        &self,
        trusted: &Checkpoint,
        guard: &ProductionGuard,
    ) -> Result<(), Error> {
        let expected_leaf = commitment_with_guard(&self.attested, guard)?;
        self.verify_leaf(expected_leaf, trusted)
    }

    fn verify_leaf(&self, expected_leaf: Digest32, trusted: &Checkpoint) -> Result<(), Error> {
        if &self.inclusion_proof.checkpoint != trusted
            || expected_leaf != self.mmr_leaf
            || self.inclusion_proof.proof.total_leaves != trusted.leaf_count as u64
        {
            return Err(Error::InvalidProof);
        }
        verify_inclusion_proof_bytes_checked(
            &self.mmr_leaf.0,
            &self.inclusion_proof.proof,
            &trusted.root,
        )
        .map_err(|_| Error::InvalidProof)?;
        Ok(())
    }
}
