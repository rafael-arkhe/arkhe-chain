use crate::{distribution::DistributionObservation, Error};
use arkhe_core::Digest32;
use arkhe_depin::{
    adapters::validate_native_receipt,
    attestation::AttestationVerdict,
    proof::{Checkpoint, CompositeProof, Mmr},
    types::{AttestedReceipt, HardwareAttestation, NativeReceipt},
};
#[cfg(feature = "synthetic-adapters")]
use arkhe_depin::{adapters::validate_native_receipt_with_guard, ProductionGuard};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequireAttestation {
    /// Anchor receipt (and optional distribution) even when NRAS is Unsupported/Denied.
    Optional,
    /// Refuse compose unless attestation is Verified.
    Verified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkBundle {
    pub receipt: NativeReceipt,
    pub distribution: Option<DistributionObservation>,
    pub attestation: AttestationVerdict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchoredNetworkBundle {
    pub bundle: NetworkBundle,
    pub proof: CompositeProof,
    pub bundle_digest: Digest32,
}

#[derive(Debug, Clone)]
pub struct NetworkPipeline {
    pub require_attestation: RequireAttestation,
}

impl Default for NetworkPipeline {
    fn default() -> Self {
        Self {
            require_attestation: RequireAttestation::Optional,
        }
    }
}

impl NetworkPipeline {
    /// Compose a network bundle into an MMR-anchored proof.
    ///
    /// Hardware evidence is attached only when `attestation` is `Verified`.
    /// A bare JWT / hardware blob without a Verified verdict is dropped and
    /// never treated as success.
    pub fn compose(
        &self,
        bundle: NetworkBundle,
        hardware: Option<HardwareAttestation>,
        mmr: &mut Mmr,
    ) -> Result<AnchoredNetworkBundle, Error> {
        validate_native_receipt(&bundle.receipt)?;
        self.compose_validated(bundle, hardware, |attested| {
            CompositeProof::anchor(attested, mmr)
        })
    }

    /// Compõe sob um `ProductionGuard` explícito (restrito à feature `synthetic-adapters`).
    #[cfg(feature = "synthetic-adapters")]
    pub fn compose_with_guard(
        &self,
        bundle: NetworkBundle,
        hardware: Option<HardwareAttestation>,
        mmr: &mut Mmr,
        guard: &ProductionGuard,
    ) -> Result<AnchoredNetworkBundle, Error> {
        validate_native_receipt_with_guard(&bundle.receipt, guard)?;
        self.compose_validated(bundle, hardware, |attested| {
            CompositeProof::anchor_with_guard(attested, mmr, guard)
        })
    }

    fn compose_validated<F>(
        &self,
        bundle: NetworkBundle,
        hardware: Option<HardwareAttestation>,
        anchor_fn: F,
    ) -> Result<AnchoredNetworkBundle, Error>
    where
        F: FnOnce(&AttestedReceipt) -> Result<CompositeProof, arkhe_depin::Error>,
    {
        if let Some(obs) = &bundle.distribution {
            if !obs.validate_structure() {
                return Err(Error::Policy("invalid distribution observation"));
            }
        }
        match (&self.require_attestation, &bundle.attestation) {
            (RequireAttestation::Verified, AttestationVerdict::Verified { .. }) => {}
            (RequireAttestation::Verified, _) => {
                return Err(Error::Policy("verified NRAS attestation required"));
            }
            (RequireAttestation::Optional, _) => {}
        }

        let hardware_attestation = match (&bundle.attestation, hardware) {
            (AttestationVerdict::Verified { .. }, Some(hw)) => Some(hw),
            (AttestationVerdict::Verified { .. }, None) => {
                return Err(Error::Policy(
                    "verified attestation requires hardware evidence to anchor",
                ));
            }
            (_, _) => None,
        };

        let attested = AttestedReceipt {
            receipt: bundle.receipt.clone(),
            hardware_attestation,
        };
        let proof = anchor_fn(&attested)?;
        let bundle_digest = bundle_commitment(&bundle, &proof.mmr_leaf)?;
        Ok(AnchoredNetworkBundle {
            bundle,
            proof,
            bundle_digest,
        })
    }

    pub fn verify(
        &self,
        anchored: &AnchoredNetworkBundle,
        trusted: &Checkpoint,
    ) -> Result<(), Error> {
        validate_native_receipt(&anchored.bundle.receipt)?;
        self.verify_validated(anchored, |proof| proof.verify(trusted))
    }

    /// Verifica sob um `ProductionGuard` explícito (restrito à feature `synthetic-adapters`).
    #[cfg(feature = "synthetic-adapters")]
    pub fn verify_with_guard(
        &self,
        anchored: &AnchoredNetworkBundle,
        trusted: &Checkpoint,
        guard: &ProductionGuard,
    ) -> Result<(), Error> {
        validate_native_receipt_with_guard(&anchored.bundle.receipt, guard)?;
        self.verify_validated(anchored, |proof| proof.verify_with_guard(trusted, guard))
    }

    fn verify_validated<F>(
        &self,
        anchored: &AnchoredNetworkBundle,
        verify_proof_fn: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(&CompositeProof) -> Result<(), arkhe_depin::Error>,
    {
        if let Some(obs) = &anchored.bundle.distribution {
            if !obs.validate_structure() {
                return Err(Error::InvalidBundle);
            }
        }
        match (&self.require_attestation, &anchored.bundle.attestation) {
            (RequireAttestation::Verified, AttestationVerdict::Verified { .. }) => {}
            (RequireAttestation::Verified, _) => {
                return Err(Error::Policy("verified NRAS attestation required"));
            }
            (RequireAttestation::Optional, _) => {}
        }
        if matches!(
            (
                &anchored.bundle.attestation,
                &anchored.proof.attested.hardware_attestation
            ),
            (AttestationVerdict::Verified { .. }, None)
        ) {
            return Err(Error::InvalidBundle);
        }
        if !matches!(
            anchored.bundle.attestation,
            AttestationVerdict::Verified { .. }
        ) && anchored.proof.attested.hardware_attestation.is_some()
        {
            return Err(Error::InvalidBundle);
        }
        if !receipts_equal(&anchored.proof.attested.receipt, &anchored.bundle.receipt) {
            return Err(Error::InvalidBundle);
        }
        verify_proof_fn(&anchored.proof)?;
        let expected = bundle_commitment(&anchored.bundle, &anchored.proof.mmr_leaf)?;
        if expected != anchored.bundle_digest {
            return Err(Error::InvalidBundle);
        }
        Ok(())
    }
}

fn receipts_equal(a: &NativeReceipt, b: &NativeReceipt) -> bool {
    a.provider == b.provider
        && a.kind == b.kind
        && a.receipt_hash == b.receipt_hash
        && a.payload == b.payload
        && a.issued_at == b.issued_at
}

fn bundle_commitment(bundle: &NetworkBundle, mmr_leaf: &Digest32) -> Result<Digest32, Error> {
    #[derive(Serialize)]
    struct Preimage<'a> {
        bundle: &'a NetworkBundle,
        mmr_leaf: &'a Digest32,
    }
    Ok(Digest32::blake3(
        b"ARKHE/NETWORK/BUNDLE/v1",
        &serde_json::to_vec(&Preimage { bundle, mmr_leaf })?,
    ))
}
