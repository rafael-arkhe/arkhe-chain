//! Offline verification in TRUSTED_ATTESTATION mode. Trust is supplied by the host,
//! never bootstrapped from witness keys or configuration inside an untrusted bundle.
use super::{keccak, Envelope, Error, MLDSA_CONTEXT};
use arkhe_verify_primitives::{
    verify_ed25519_strict, verify_ml_dsa_44_with_context_bytes,
    verify_ml_dsa_65_with_context_bytes, SignatureError, SuiteId, SuitePolicy,
    ED25519_SIGNATURE_LEN, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const ATTEST_CONTEXT: &[u8] = b"ARKHE_RBB_ATTEST_V1";

/// Registro canônico de contextos FIPS 204 não vazios compartilhado com `arkhe-verify-primitives`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fips204Context {
    WormgraphV1,
    EvidentialV2,
    EvidentialV3,
    HybridPqcV1,
    AfirV2,
    Rfc0002V1,
    C2paClaimV1,
    RbbEvidenceV3,
    RbbAttestV1,
}

impl Fips204Context {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::WormgraphV1 => b"arkhe-wormgraph-v1",
            Self::EvidentialV2 => b"arkhe-evidential-v2",
            Self::EvidentialV3 => b"arkhe-evidential-v3",
            Self::HybridPqcV1 => b"arkhe-hybrid-pqc-v1",
            Self::AfirV2 => b"arkhe-afir-v2",
            Self::Rfc0002V1 => b"arkhe-rfc0002-v1",
            Self::C2paClaimV1 => b"arkhe-c2pa-claim-v1",
            Self::RbbEvidenceV3 => MLDSA_CONTEXT,
            Self::RbbAttestV1 => ATTEST_CONTEXT,
        }
    }

    pub fn from_bytes(ctx: &[u8]) -> Option<Self> {
        match ctx {
            b"arkhe-wormgraph-v1" => Some(Self::WormgraphV1),
            b"arkhe-evidential-v2" => Some(Self::EvidentialV2),
            b"arkhe-evidential-v3" => Some(Self::EvidentialV3),
            b"arkhe-hybrid-pqc-v1" => Some(Self::HybridPqcV1),
            b"arkhe-afir-v2" => Some(Self::AfirV2),
            b"arkhe-rfc0002-v1" => Some(Self::Rfc0002V1),
            b"arkhe-c2pa-claim-v1" => Some(Self::C2paClaimV1),
            MLDSA_CONTEXT => Some(Self::RbbEvidenceV3),
            ATTEST_CONTEXT => Some(Self::RbbAttestV1),
            _ => None,
        }
    }

    pub fn is_registered(ctx: &[u8]) -> bool {
        Self::from_bytes(ctx).is_some()
    }
}

/// Verifica assinatura ML-DSA-65 isolada usando um contexto registrado em [`Fips204Context`].
pub fn verify_mldsa65(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
    ctx: &[u8],
) -> Result<(), Error> {
    if !Fips204Context::is_registered(ctx) {
        return Err(Error::Signature);
    }
    if pk_bytes.len() != MLDSA65_PK_LEN || sig_bytes.len() != MLDSA65_SIG_LEN {
        return Err(Error::SignatureLength);
    }
    let pk = ml_dsa_65::PublicKey::try_from_bytes(
        pk_bytes.try_into().map_err(|_| Error::SignatureLength)?,
    )
    .map_err(|_| Error::Signature)?;
    let sig: [u8; MLDSA65_SIG_LEN] = sig_bytes.try_into().map_err(|_| Error::SignatureLength)?;
    if !pk.verify(message, &sig, ctx) {
        return Err(Error::Signature);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridKey {
    pub ed25519: [u8; 32],
    pub mldsa: Vec<u8>,
}

/// Verifies a hybrid Ed25519 + ML-DSA signature for an explicit [`SuiteId`]
/// under an explicit [`SuitePolicy`], dispatching through
/// `arkhe-verify-primitives`.
pub fn verify_hybrid_with_policy(
    key: &HybridKey,
    digest: &[u8; 32],
    ed: &[u8],
    ml: &[u8],
    ctx: &[u8],
    suite: SuiteId,
    policy: &SuitePolicy,
) -> Result<(), Error> {
    policy.require_allowed(suite).map_err(|_| Error::Profile)?;
    if ed.len() != ED25519_SIGNATURE_LEN {
        return Err(Error::SignatureLength);
    }
    verify_ed25519_strict(digest, ed, &key.ed25519).map_err(|err| match err {
        SignatureError::WrongSignatureLength { .. } => Error::SignatureLength,
        _ => Error::Signature,
    })?;

    let pqc_result = match suite {
        SuiteId::MlDsa44 => {
            if ml.len() != ML_DSA_44_SIGNATURE_LEN || key.mldsa.len() != ML_DSA_44_PUBLIC_KEY_LEN {
                return Err(Error::SignatureLength);
            }
            verify_ml_dsa_44_with_context_bytes(digest, ml, &key.mldsa, ctx)
        }
        SuiteId::MlDsa65 => {
            if ml.len() != ML_DSA_65_SIGNATURE_LEN || key.mldsa.len() != ML_DSA_65_PUBLIC_KEY_LEN {
                return Err(Error::SignatureLength);
            }
            verify_ml_dsa_65_with_context_bytes(digest, ml, &key.mldsa, ctx)
        }
        SuiteId::Ed25519 => return Err(Error::Profile),
    };

    pqc_result.map_err(|err| match err {
        SignatureError::WrongPublicKeyLength { .. }
        | SignatureError::WrongSignatureLength { .. } => Error::SignatureLength,
        _ => Error::Signature,
    })
}

pub fn verify_hybrid(
    key: &HybridKey,
    digest: &[u8; 32],
    ed: &[u8],
    ml: &[u8],
    ctx: &[u8],
) -> Result<(), Error> {
    let suite = match (key.mldsa.len(), ml.len()) {
        (ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN) => SuiteId::MlDsa44,
        (ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN) => SuiteId::MlDsa65,
        _ => return Err(Error::SignatureLength),
    };
    verify_hybrid_with_policy(key, digest, ed, ml, ctx, suite, &SuitePolicy::rbb_compat())
}

/// Despacha verificação híbrida pelo `profile_id` do cabeçalho RBB.
/// Somente aceita `profile_id == 1` (`ML-DSA-44`) quando `rbb-legacy-mldsa44` está habilitada.
pub fn verify_hybrid_for_profile(
    profile_id: u16,
    key: &HybridKey,
    digest: &[u8; 32],
    ed: &[u8],
    ml: &[u8],
    ctx: &[u8],
) -> Result<(), Error> {
    match profile_id {
        PROFILE_ID_MLDSA65 => verify_hybrid(key, digest, ed, ml, ctx),
        #[cfg(feature = "rbb-legacy-mldsa44")]
        PROFILE_ID_LEGACY_MLDSA44 => verify_hybrid_legacy_mldsa44(key, digest, ed, ml, ctx),
        _ => Err(Error::Profile),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keyset {
    pub org_id: [u8; 32],
    pub version: u64,
    pub key: HybridKey,
    pub registered_block: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub revoked_at: Option<u64>,
}

// Small canonical-CBOR writer for the closed assessment schema. No generic map/float serialization.
fn uint(out: &mut Vec<u8>, major: u8, value: u64) {
    match value {
        0..=23 => out.push(major << 5 | value as u8),
        24..=255 => out.extend([major << 5 | 24, value as u8]),
        256..=65535 => {
            out.push(major << 5 | 25);
            out.extend((value as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            out.push(major << 5 | 26);
            out.extend((value as u32).to_be_bytes());
        }
        _ => {
            out.push(major << 5 | 27);
            out.extend(value.to_be_bytes());
        }
    }
}
fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    uint(out, 2, value.len() as u64);
    out.extend(value);
}
fn array(out: &mut Vec<u8>, n: u64) {
    uint(out, 4, n);
}
fn number(out: &mut Vec<u8>, n: u64) {
    uint(out, 0, n);
}
fn digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(payload);
    *h.finalize().as_bytes()
}

impl Keyset {
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        if self.key.mldsa.len() != ML_DSA_44_PUBLIC_KEY_LEN
            && self.key.mldsa.len() != ML_DSA_65_PUBLIC_KEY_LEN
        {
            return Err(Error::SignatureLength);
        }
        let mut out = Vec::new();
        array(&mut out, 8);
        bytes(&mut out, &self.org_id);
        number(&mut out, self.version);
        bytes(&mut out, &self.key.ed25519);
        bytes(&mut out, &self.key.mldsa);
        number(&mut out, self.registered_block);
        number(&mut out, self.valid_from);
        number(&mut out, self.valid_until);
        match self.revoked_at {
            Some(t) => number(&mut out, t),
            None => out.push(0xf6),
        }
        Ok(digest(b"AKG:KEYSET:SNAPSHOT:v1\0", &out))
    }
}

#[derive(Debug, Clone)]
pub struct Witness {
    pub id: [u8; 32],
    pub key: HybridKey,
}

/// All values in this structure must come from the application's pinned, authenticated configuration.
#[derive(Debug, Clone)]
pub struct Trust {
    pub config_digest: [u8; 32],
    pub epoch: u64,
    pub chain_id: [u8; 32],
    pub genesis: [u8; 32],
    pub registry: [u8; 20],
    pub anchor: [u8; 20],
    pub registry_code_hash: [u8; 32],
    pub anchor_code_hash: [u8; 32],
    pub policy_catalog_digest: [u8; 32],
    pub mmr_profile_digest: [u8; 32],
    pub witnesses: Vec<Witness>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub config_digest: [u8; 32],
    pub epoch: u64,
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub registry_code_hash: [u8; 32],
    pub anchor_code_hash: [u8; 32],
    pub envelope_commitment: [u8; 32],
    pub evidence_manifest_digest: [u8; 32],
    pub keyset_digest: [u8; 32],
    pub policy_catalog_digest: [u8; 32],
    pub watermark: u64,
    pub expected_events: u64,
    pub present_events: u64,
    pub gaps: u64,
    /// Bits 0..5: institution, signatures, anchor, temporal evidence, policy binding, continuity.
    pub verified_properties: u8,
    pub issued_at: u64,
    pub expires_at: u64,
    pub first_anchored_at: u64,
    pub first_anchored_block: u64,
    pub previous_accepted_id: [u8; 32],
}

impl Assessment {
    pub fn canonical_cbor(&self, env: &Envelope) -> Result<Vec<u8>, Error> {
        let h = &env.header;
        let mut out = Vec::new();
        uint(&mut out, 5, 14);
        number(&mut out, 0);
        number(&mut out, 1);
        number(&mut out, 1);
        array(&mut out, 2);
        bytes(&mut out, &self.config_digest);
        number(&mut out, self.epoch);
        number(&mut out, 2);
        array(&mut out, 2);
        bytes(&mut out, &h.anchor_chain_id);
        bytes(&mut out, &h.anchor_genesis_hash);
        number(&mut out, 3);
        array(&mut out, 5);
        number(&mut out, self.block_number);
        bytes(&mut out, &self.block_hash);
        bytes(&mut out, &self.state_root);
        number(&mut out, self.first_anchored_at);
        number(&mut out, self.first_anchored_block);
        number(&mut out, 4);
        array(&mut out, 4);
        bytes(&mut out, &h.registry_address);
        bytes(&mut out, &h.anchor_address);
        bytes(&mut out, &self.registry_code_hash);
        bytes(&mut out, &self.anchor_code_hash);
        number(&mut out, 5);
        array(&mut out, 4);
        bytes(&mut out, &h.org_id);
        bytes(&mut out, &h.stream_id);
        number(&mut out, h.sequence);
        bytes(&mut out, &h.checkpoint_id()?);
        number(&mut out, 6);
        array(&mut out, 2);
        bytes(&mut out, &self.envelope_commitment);
        bytes(&mut out, &self.evidence_manifest_digest);
        number(&mut out, 7);
        bytes(&mut out, &self.keyset_digest);
        number(&mut out, 8);
        bytes(&mut out, &self.policy_catalog_digest);
        number(&mut out, 9);
        array(&mut out, 4);
        number(&mut out, self.watermark);
        number(&mut out, self.expected_events);
        number(&mut out, self.present_events);
        number(&mut out, self.gaps);
        number(&mut out, 10);
        number(&mut out, self.verified_properties as u64);
        number(&mut out, 11);
        array(&mut out, 2);
        number(&mut out, self.issued_at);
        number(&mut out, self.expires_at);
        number(&mut out, 12);
        number(&mut out, h.source_kind as u64);
        number(&mut out, 13);
        bytes(&mut out, &self.previous_accepted_id);
        Ok(out)
    }
    pub fn digest(&self, env: &Envelope) -> Result<[u8; 32], Error> {
        Ok(digest(b"AKG:ASSESSMENT:v1\0", &self.canonical_cbor(env)?))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vote {
    pub witness_id: [u8; 32],
    pub ed25519_signature: Vec<u8>,
    pub mldsa_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointReport {
    pub checkpoint_id: [u8; 32],
    pub reference_block: u64,
    pub fresh: Option<bool>,
    pub coverage_complete: bool,
    pub trust_mode: &'static str,
}

/// Verifies checkpoint identity, hybrid signatures and attested institutional/anchor binding
/// using the RBB compatibility suite policy (`MlDsa65` and legacy `MlDsa44`).
/// For strict post-quantum enforcement (`SuitePolicy::mldsa65_only()`), call
/// [`verify_attested_checkpoint_with_policy`].
pub fn verify_attested_checkpoint(
    env: &Envelope,
    keyset: &Keyset,
    assessment: &Assessment,
    votes: &[Vote],
    trust: &Trust,
    now: Option<u64>,
) -> Result<CheckpointReport, Error> {
    verify_attested_checkpoint_with_policy(
        env,
        keyset,
        assessment,
        votes,
        trust,
        now,
        &SuitePolicy::rbb_compat(),
    )
}

/// Verifies checkpoint identity, hybrid signatures and attested institutional/anchor binding
/// under an explicit [`SuitePolicy`].
/// Does not claim to verify a WER or MMR inclusion: use mmr::verify for those properties.
pub fn verify_attested_checkpoint_with_policy(
    env: &Envelope,
    keyset: &Keyset,
    assessment: &Assessment,
    votes: &[Vote],
    trust: &Trust,
    now: Option<u64>,
    policy: &SuitePolicy,
) -> Result<CheckpointReport, Error> {
    let h = &env.header;
    h.validate()?;
    let header_suite = h.suite_id()?;
    policy
        .require_allowed(header_suite)
        .map_err(|_| Error::Profile)?;
    if trust.witnesses.len() != 4 || votes.len() > 4 {
        return Err(Error::Quorum);
    }
    let mut identities = HashSet::new();
    let mut ed_keys = HashSet::new();
    let mut ml_keys = HashSet::new();
    for witness in &trust.witnesses {
        if !identities.insert(witness.id)
            || !ed_keys.insert(witness.key.ed25519)
            || !ml_keys.insert(keccak(&witness.key.mldsa))
        {
            return Err(Error::Quorum);
        }
    }
    if h.anchor_chain_id != trust.chain_id
        || h.anchor_genesis_hash != trust.genesis
        || h.registry_address != trust.registry
        || h.anchor_address != trust.anchor
        || h.mmr_profile_digest != trust.mmr_profile_digest
        || assessment.config_digest != trust.config_digest
        || assessment.epoch != trust.epoch
        || assessment.registry_code_hash != trust.registry_code_hash
        || assessment.anchor_code_hash != trust.anchor_code_hash
        || assessment.policy_catalog_digest != trust.policy_catalog_digest
        || assessment.envelope_commitment != env.commitment()?
        || assessment.keyset_digest != keyset.digest_for_profile(h.profile_id)?
        || keyset.org_id != h.org_id
        || keyset.version != h.keyset_version
        || keccak(&keyset.key.ed25519) != h.ed25519_key_id
        || keccak(&keyset.key.mldsa) != h.mldsa_key_id
        || keyset.registered_block > assessment.first_anchored_block
        || assessment.first_anchored_block > assessment.block_number
        || assessment.previous_accepted_id != h.prev_checkpoint_id
        || assessment.verified_properties != 0x3f
        || assessment.block_hash == [0; 32]
        || assessment.state_root == [0; 32]
        || assessment.evidence_manifest_digest == [0; 32]
    {
        return Err(Error::Binding);
    }
    if keyset.valid_from > h.declared_signed_at
        || h.declared_signed_at >= keyset.valid_until
        || assessment.first_anchored_at < h.declared_signed_at
        || assessment.first_anchored_at >= keyset.valid_until
        || assessment.first_anchored_at > assessment.issued_at
        || keyset
            .revoked_at
            .is_some_and(|t| assessment.first_anchored_at >= t)
        || assessment.expires_at < assessment.issued_at
        || assessment.expires_at - assessment.issued_at > 86400
    {
        return Err(Error::Time);
    }
    if let Some(now) = now {
        if assessment.issued_at > now.saturating_add(300) {
            return Err(Error::Time);
        }
    }
    verify_hybrid_with_policy(
        &keyset.key,
        &h.checkpoint_id()?,
        &env.ed25519_signature,
        &env.mldsa_signature,
        MLDSA_CONTEXT,
        header_suite,
        policy,
    )?;
    let digest = assessment.digest(env)?;
    let mut seen = HashSet::new();
    for vote in votes {
        if !seen.insert(vote.witness_id) {
            return Err(Error::Quorum);
        }
        let witness = trust
            .witnesses
            .iter()
            .find(|w| w.id == vote.witness_id)
            .ok_or(Error::Quorum)?;
        let witness_suite = match witness.key.mldsa.len() {
            ML_DSA_44_PUBLIC_KEY_LEN => SuiteId::MlDsa44,
            ML_DSA_65_PUBLIC_KEY_LEN => SuiteId::MlDsa65,
            _ => return Err(Error::SignatureLength),
        };
        verify_hybrid_with_policy(
            &witness.key,
            &digest,
            &vote.ed25519_signature,
            &vote.mldsa_signature,
            ATTEST_CONTEXT,
            witness_suite,
            policy,
        )?;
    }
    if seen.len() < 3 {
        return Err(Error::Quorum);
    }
    Ok(CheckpointReport {
        checkpoint_id: h.checkpoint_id()?,
        reference_block: assessment.block_number,
        fresh: now.map(|n| n >= assessment.issued_at && n < assessment.expires_at),
        coverage_complete: assessment.gaps == 0
            && assessment.expected_events == assessment.present_events,
        trust_mode: "TRUSTED_ATTESTATION",
    })
}
