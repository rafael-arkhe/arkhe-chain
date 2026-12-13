//! Offline membership uses the existing Arkhe MMR profile and SignedCheckpoint.
//! Production checkpoints require an external RFC 3161 CMS TSA token or k-of-n
//! witness cosignature quorum attached and verified before committing.
use crate::{
    crypto::{Envelope, Hash},
    protocol::{Authorization, ExecutionReceipt, AUTH, RECEIPT},
    require, Error, Result,
};
use arkhe_core::Digest32;
use arkhe_verify_core::mmr::profile::PROFILE_DIGEST_HEX;
use arkhe_verify_core::mmr::{build_root_and_proof, verify_proof_at, ProofStep};
use arkhe_verify_core::release_keyset::{admit_with_domain, DelegateSignature};
use arkhe_verify_core::rfc3161::verify_rfc3161_cms_token;
use arkhe_wormgraph::{
    anchor::{
        CheckpointTrust, SignedCheckpoint, TimestampProof, WitnessCosignature, WitnessQuorumTrust,
        WITNESS_SIG_DOMAIN,
    },
    regenerate::{rebuild, CheckpointBinding},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// External attestation attached to a [`SignedCheckpoint`] before committing.
#[derive(Debug, Clone)]
pub enum CheckpointAttestation {
    /// Verified RFC 3161 CMS `TimeStampToken` backed by pinned X.509 TSA root certificates.
    Rfc3161Cms {
        proof: TimestampProof,
        pinned_root_certs_der: Vec<Vec<u8>>,
    },
    /// Independent k-of-n witness cosignature quorum over the checkpoint digest.
    WitnessQuorum {
        signatures: Vec<WitnessCosignature>,
        trust: WitnessQuorumTrust,
    },
}

/// External checkpoint attestation provider (RFC 3161 CMS TSA or witness quorum).
#[async_trait]
pub trait CheckpointAttester: Send + Sync {
    async fn attest(&self, checkpoint: &SignedCheckpoint) -> Result<CheckpointAttestation>;
}

/// Default fail-closed attester when no external TSA or witness quorum is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct AbsentCheckpointAttester;

#[async_trait]
impl CheckpointAttester for AbsentCheckpointAttester {
    async fn attest(&self, _checkpoint: &SignedCheckpoint) -> Result<CheckpointAttestation> {
        Err(Error::Rejected(
            "FAIL_CLOSED: external checkpoint attester (RFC 3161 CMS TSA or witness quorum) unavailable",
        ))
    }
}

/// Witness-quorum attester signing checkpoints with an explicit set of independent witness keys.
pub struct WitnessQuorumAttester {
    witness_keys: Vec<SigningKey>,
    threshold: usize,
}

impl WitnessQuorumAttester {
    pub fn new(witness_keys: Vec<SigningKey>, threshold: usize) -> Result<Self> {
        require(
            threshold >= 1 && threshold <= witness_keys.len(),
            "invalid witness quorum threshold",
        )?;
        Ok(Self {
            witness_keys,
            threshold,
        })
    }

    pub fn trust(&self) -> WitnessQuorumTrust {
        WitnessQuorumTrust {
            witness_public_keys: self
                .witness_keys
                .iter()
                .map(|k| k.verifying_key().to_bytes())
                .collect(),
            threshold: self.threshold,
        }
    }
}

#[async_trait]
impl CheckpointAttester for WitnessQuorumAttester {
    async fn attest(&self, checkpoint: &SignedCheckpoint) -> Result<CheckpointAttestation> {
        let signatures = self
            .witness_keys
            .iter()
            .map(|key| checkpoint.sign_witness(key))
            .collect();
        Ok(CheckpointAttestation::WitnessQuorum {
            signatures,
            trust: self.trust(),
        })
    }
}

/// Sign a [`CheckpointBinding`] and attach a verified external attestation (RFC 3161 CMS or
/// k-of-n witness quorum). Fails closed if the attester is unavailable or returns an invalid proof.
pub async fn attest_signed_checkpoint(
    binding: &CheckpointBinding,
    log_id: Hash,
    issued_at: u64,
    checkpoint_key: &SigningKey,
    attester: &dyn CheckpointAttester,
) -> Result<SignedCheckpoint> {
    let mut checkpoint = SignedCheckpoint::from_binding(binding, log_id, issued_at, String::new());
    checkpoint.signature_hex =
        hex::encode(checkpoint_key.sign(&checkpoint.signing_bytes()).to_bytes());

    let attestation = attester.attest(&checkpoint).await?;
    match attestation {
        CheckpointAttestation::Rfc3161Cms {
            proof,
            pinned_root_certs_der,
        } => {
            require(
                !pinned_root_certs_der.is_empty(),
                "FAIL_CLOSED: RFC 3161 CMS attestation requires pinned TSA root certificates",
            )?;
            let TimestampProof::Rfc3161CmsToken {
                ref tsa_id,
                ref token_der_hex,
                gen_time,
                ref message_imprint_hex,
            } = proof
            else {
                return Err(Error::Rejected(
                    "FAIL_CLOSED: RFC 3161 attestation must be Rfc3161CmsToken",
                ));
            };
            require(!tsa_id.trim().is_empty(), "empty RFC 3161 CMS tsa_id")?;
            let expected_imprint = checkpoint.timestamp_imprint();
            require(
                message_imprint_hex == &hex::encode(expected_imprint),
                "RFC 3161 CMS message_imprint mismatch",
            )?;
            let token_der = hex::decode(token_der_hex)
                .map_err(|_| Error::Rejected("invalid RFC 3161 CMS token hex"))?;
            let verified =
                verify_rfc3161_cms_token(&token_der, &expected_imprint, &pinned_root_certs_der)
                    .map_err(|_| Error::Rejected("RFC 3161 CMS verification failed"))?;
            require(
                verified.gen_time == gen_time,
                "RFC 3161 CMS genTime mismatch",
            )?;
            checkpoint.timestamp_proof = Some(proof);
        }
        CheckpointAttestation::WitnessQuorum { signatures, trust } => {
            require(
                trust.threshold >= 1 && !trust.witness_public_keys.is_empty(),
                "FAIL_CLOSED: invalid witness quorum trust",
            )?;
            let mut delegates = Vec::with_capacity(signatures.len());
            for vote in &signatures {
                let raw_sig = hex::decode(&vote.signature_hex)
                    .map_err(|_| Error::Rejected("invalid witness signature hex"))?;
                let sig_bytes: [u8; 64] = raw_sig
                    .try_into()
                    .map_err(|_| Error::Rejected("invalid witness signature length"))?;
                delegates.push(DelegateSignature {
                    public_key: vote.public_key,
                    signature: sig_bytes,
                });
            }
            admit_with_domain(
                WITNESS_SIG_DOMAIN,
                &checkpoint.checkpoint_digest(),
                &trust.witness_public_keys,
                trust.threshold,
                &delegates,
            )
            .map_err(|_| Error::Rejected("FAIL_CLOSED: external witness quorum rejected"))?;
            checkpoint.witness_signatures = signatures;
        }
    }

    Ok(checkpoint)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionPackage {
    pub checkpoint: SignedCheckpoint,
    pub position: u64,
    pub record: Hash,
    pub proof: Vec<ProofStep>,
    pub receipt: Envelope,
    pub authorization: Envelope,
}
/// SQL-backed append log, with serialization shared with admission.
/// Requires an external [`CheckpointAttester`] (RFC 3161 CMS TSA or k-of-n witness quorum)
/// to verify and attach external attestation before committing the transaction.
pub async fn append_receipt(
    pool: &PgPool,
    tenant: Uuid,
    effect: Hash,
    log_id: Hash,
    checkpoint_key: &SigningKey,
    audit_key: &VerifyingKey,
    attester: &dyn CheckpointAttester,
) -> Result<InclusionPackage> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT singleton FROM ritual_control WHERE singleton FOR UPDATE")
        .fetch_one(&mut *tx)
        .await?;
    let row = sqlx::query(
        "SELECT tenant,state,receipt,auth_id FROM ritual_effects WHERE id=$1 FOR UPDATE",
    )
    .bind(effect.as_slice())
    .fetch_one(&mut *tx)
    .await?;
    require(
        row.get::<Uuid, _>("tenant") == tenant && row.get::<String, _>("state") == "confirmed",
        "unconfirmed or foreign effect",
    )?;
    let signed: Envelope = serde_json::from_value(row.get("receipt"))?;
    let receipt: ExecutionReceipt = signed.open(RECEIPT, audit_key)?;
    let auth_json: serde_json::Value =
        sqlx::query_scalar("SELECT envelope FROM ritual_authorizations WHERE id=$1")
            .bind(row.get::<Uuid, _>("auth_id"))
            .fetch_one(&mut *tx)
            .await?;
    let authorization = serde_json::from_value(auth_json)?;
    let record = receipt.commitment()?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ritual_log_leaves WHERE tenant=$1")
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
    require(n < 100_000, "log export limit")?;
    sqlx::query("INSERT INTO ritual_log_leaves(tenant,position,effect,record_hash) VALUES($1,$2,$3,$4) ON CONFLICT(tenant,effect) DO NOTHING")
        .bind(tenant).bind(n).bind(effect.as_slice()).bind(record.as_slice()).execute(&mut *tx).await?;
    let rows=sqlx::query("SELECT effect,position,record_hash FROM ritual_log_leaves WHERE tenant=$1 ORDER BY position").bind(tenant).fetch_all(&mut *tx).await?;
    let mut target = None;
    let mut records = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        require(r.get::<i64, _>("position") == i as i64, "noncontiguous log")?;
        let bytes: Vec<u8> = r.get("record_hash");
        let h: Hash = bytes
            .try_into()
            .map_err(|_| Error::Rejected("log digest length"))?;
        if r.get::<Vec<u8>, _>("effect") == effect {
            require(h == record, "stored receipt hash mismatch")?;
            target = Some(i);
        }
        records.push(Digest32(h));
    }
    let target = target.ok_or(Error::Rejected("record absent"))?;
    let snapshot = rebuild(&records).map_err(|_| Error::Rejected("MMR regeneration failed"))?;
    let leaves: Vec<Vec<u8>> = records.iter().map(|h| h.0.to_vec()).collect();
    let (root, proof) =
        build_root_and_proof(&leaves, target).map_err(|_| Error::Rejected("MMR proof failed"))?;
    require(root == snapshot.root.0, "MMR profile mismatch")?;
    let profile: Hash = hex::decode(PROFILE_DIGEST_HEX)
        .map_err(|_| Error::Rejected("profile hex"))?
        .try_into()
        .map_err(|_| Error::Rejected("profile length"))?;
    let binding = CheckpointBinding {
        tenant_id: tenant.to_string(),
        stream_id: "ritual-receipts-v1".into(),
        leaf_count: snapshot.leaf_count,
        mmr_size: snapshot.mmr_size,
        root: snapshot.root,
        peaks: snapshot.peaks,
        profile_digest: Digest32(profile),
        covered_up_to: *records.last().ok_or(Error::Rejected("empty log"))?,
    };
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await?;
    let checkpoint =
        attest_signed_checkpoint(&binding, log_id, now as u64, checkpoint_key, attester).await?;
    tx.commit().await?;
    Ok(InclusionPackage {
        checkpoint,
        position: target as u64,
        record,
        proof,
        receipt: signed,
        authorization,
    })
}
pub fn verify(
    package: &InclusionPackage,
    trust: &CheckpointTrust,
    audit_key: &VerifyingKey,
) -> Result<()> {
    package
        .checkpoint
        .verify(&package.checkpoint.binding(), trust)
        .map_err(|_| Error::Rejected("checkpoint untrusted"))?;
    require(
        package.checkpoint.leaf_count <= 100_000 && package.proof.len() <= 128,
        "proof limits",
    )?;
    require(
        package.position < package.checkpoint.leaf_count,
        "proof position out of range",
    )?;
    let receipt: ExecutionReceipt = package.receipt.open(RECEIPT, audit_key)?;
    require(
        receipt.commitment()? == package.record,
        "receipt record mismatch",
    )?;
    let valid = verify_proof_at(
        &package.record,
        package.checkpoint.leaf_count as usize,
        package.position as usize,
        &package.proof,
        &package.checkpoint.root,
    )
    .map_err(|_| Error::Rejected("invalid proof"))?;
    require(valid, "inclusion root mismatch")
}
/// Verify signed gate authorization separately from membership. Policy revocation
/// at dispatch is attested by the trusted dispatch service, not by the MMR.
pub fn verify_authorization(
    package: &InclusionPackage,
    trust: &CheckpointTrust,
    audit_key: &VerifyingKey,
    gate_key: &VerifyingKey,
) -> Result<()> {
    verify(package, trust, audit_key)?;
    let receipt: ExecutionReceipt = package.receipt.open(RECEIPT, audit_key)?;
    let auth: Authorization = package.authorization.open(AUTH, gate_key)?;
    require(
        auth.allow
            && auth.commitment()? == receipt.authorization
            && auth.effect == receipt.effect
            && auth.analysis == receipt.analysis
            && auth.policy == receipt.policy
            && auth.tenant.to_string() == trust.tenant_id
            && auth.issued <= receipt.dispatched_at
            && receipt.dispatched_at < auth.expires,
        "offline authorization mismatch",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::TimestampAuthorityTrust;
    use std::collections::BTreeMap;

    fn sample_binding() -> CheckpointBinding {
        let leaf = Digest32([0x11u8; 32]);
        let snapshot = rebuild(&[leaf]).expect("rebuild mmr");
        let profile: Hash = hex::decode(PROFILE_DIGEST_HEX)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        CheckpointBinding {
            tenant_id: Uuid::nil().to_string(),
            stream_id: "ritual-receipts-v1".into(),
            leaf_count: snapshot.leaf_count,
            mmr_size: snapshot.mmr_size,
            root: snapshot.root,
            peaks: snapshot.peaks,
            profile_digest: Digest32(profile),
            covered_up_to: leaf,
        }
    }

    #[tokio::test]
    async fn absent_attester_fails_closed() {
        let binding = sample_binding();
        let key = SigningKey::from_bytes(&[20; 32]);
        let err =
            attest_signed_checkpoint(&binding, [21; 32], 1_500, &key, &AbsentCheckpointAttester)
                .await
                .expect_err("absent attester must fail closed");
        assert!(matches!(err, Error::Rejected(_)));
    }

    #[tokio::test]
    async fn witness_quorum_attester_produces_verifiable_production_checkpoint() {
        let binding = sample_binding();
        let key = SigningKey::from_bytes(&[20; 32]);
        let attester = WitnessQuorumAttester::new(
            vec![
                SigningKey::from_bytes(&[31; 32]),
                SigningKey::from_bytes(&[32; 32]),
            ],
            2,
        )
        .expect("attester");
        let checkpoint = attest_signed_checkpoint(&binding, [21; 32], 1_500, &key, &attester)
            .await
            .expect("attest checkpoint");

        let trust = CheckpointTrust {
            log_id: [21; 32],
            public_key: key.verifying_key().to_bytes(),
            tenant_id: binding.tenant_id.clone(),
            stream_id: binding.stream_id.clone(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1_000,
            latest_issued_at: 2_000,
            rotated_keys: vec![],
            witness_quorum: Some(attester.trust()),
            timestamp_trust: None,
            timestamp_authority: None,
        };
        checkpoint
            .verify(&binding, &trust)
            .expect("witness-attested checkpoint must verify under production trust");
    }

    struct LocalRfc3161CmsAttester {
        root_der: Vec<u8>,
        leaf_der: Vec<u8>,
        leaf_seed: [u8; 32],
        gen_time: u64,
    }

    #[async_trait]
    impl CheckpointAttester for LocalRfc3161CmsAttester {
        async fn attest(&self, checkpoint: &SignedCheckpoint) -> Result<CheckpointAttestation> {
            let imprint = checkpoint.timestamp_imprint();
            let cms_der = build_rfc3161_cms_token_from_seed(
                &imprint,
                77,
                self.gen_time,
                &self.leaf_seed,
                std::slice::from_ref(&self.leaf_der),
            )
            .map_err(|_| Error::Rejected("cms build failed"))?;
            Ok(CheckpointAttestation::Rfc3161Cms {
                proof: TimestampProof::Rfc3161CmsToken {
                    tsa_id: "ritual-tsa-1".into(),
                    token_der_hex: hex::encode(cms_der),
                    gen_time: self.gen_time,
                    message_imprint_hex: hex::encode(imprint),
                },
                pinned_root_certs_der: vec![self.root_der.clone()],
            })
        }
    }

    #[tokio::test]
    async fn rfc3161_cms_attester_produces_verifiable_production_checkpoint() {
        let binding = sample_binding();
        let key = SigningKey::from_bytes(&[20; 32]);
        let root_seed = [0x41u8; 32];
        let leaf_seed = [0x42u8; 32];
        let (root_der, leaf_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).expect("chain");
        let attester = LocalRfc3161CmsAttester {
            root_der: root_der.clone(),
            leaf_der,
            leaf_seed,
            gen_time: 1_505,
        };

        let checkpoint = attest_signed_checkpoint(&binding, [21; 32], 1_500, &key, &attester)
            .await
            .expect("attest checkpoint with RFC 3161 CMS");
        let trust = CheckpointTrust {
            log_id: [21; 32],
            public_key: key.verifying_key().to_bytes(),
            tenant_id: binding.tenant_id.clone(),
            stream_id: binding.stream_id.clone(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1_000,
            latest_issued_at: 2_000,
            rotated_keys: vec![],
            witness_quorum: None,
            timestamp_trust: None,
            timestamp_authority: Some(TimestampAuthorityTrust {
                trusted_authorities: BTreeMap::new(),
                pinned_tsa_root_certs_der_hex: vec![hex::encode(root_der)],
                max_skew_secs: 60,
                required: true,
                require_rfc3161_cms: true,
            }),
        };
        checkpoint
            .verify(&binding, &trust)
            .expect("RFC 3161 CMS attested checkpoint must verify under production trust");
    }
}
