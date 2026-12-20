//! Offline membership uses the existing Arkhe MMR profile and SignedCheckpoint.
//! Checkpoint time and witness cosignatures are obtained from `arkhe-anchor-gateway`
//! (RFC 3161 CMS TSA + k-of-n Ed25519 witnesses), never from local Postgres `clock_timestamp()`.
use crate::{
    crypto::{Envelope, Hash},
    protocol::{Authorization, ExecutionReceipt, AUTH, RECEIPT},
    require, Error, Result,
};
use arkhe_core::Digest32;
use arkhe_verify_core::anchor_attestation::{
    AnchorTimestampProof, AnchorWitnessSignature as AttestationWitness,
};
use arkhe_verify_core::mmr::{verify_inclusion_proof_bytes_checked, InclusionProof, Mmr};
use arkhe_verify_core::release_keyset::{admit_with_domain, DelegateSignature};
use arkhe_verify_core::rfc3161::verify_rfc3161_cms_token;
use arkhe_wormgraph::{
    anchor::{
        CheckpointTrust, SignedCheckpoint, TimestampProof, WitnessCosignature, WitnessQuorumTrust,
        WITNESS_SIG_DOMAIN,
    },
    regenerate::{rebuild, CheckpointBinding, PROFILE_DIGEST_HEX},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Resultado de uma inserção incremental O(log N) de folha no MMR de um tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrementalAppend {
    pub position: u64,
    pub root: Hash,
    pub proof: InclusionProof,
    /// Novos nós pós-ordem `(node_index, node_hash)` a persistir (`1 + trailing_ones`).
    pub new_nodes: Vec<(u64, Hash)>,
}

/// Estado incremental de picos MMR mantido por tenant para evitar varredura completa
/// de `ritual_log_leaves` e reconstrução duplicada em memória.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantMmrState {
    pub tenant: Uuid,
    pub leaf_count: u64,
    pub mmr_size: u64,
    pub peaks: Vec<Hash>,
    pub last_record_hash: Option<Hash>,
}

impl TenantMmrState {
    /// Cria um estado MMR vazio para um tenant sem folhas persistidas.
    pub fn empty(tenant: Uuid) -> Self {
        Self {
            tenant,
            leaf_count: 0,
            mmr_size: 0,
            peaks: Vec::new(),
            last_record_hash: None,
        }
    }

    /// Reconstrói e valida o estado incremental carregado do banco de dados.
    pub fn from_persisted(
        tenant: Uuid,
        leaf_count: u64,
        mmr_size: u64,
        peaks: Vec<Hash>,
        last_record_hash: Option<Hash>,
    ) -> Result<Self> {
        let expected_mmr_size = leaf_count
            .saturating_mul(2)
            .saturating_sub(leaf_count.count_ones() as u64);
        require(
            mmr_size == expected_mmr_size,
            "persisted tenant MMR size mismatch",
        )?;
        require(
            peaks.len() == leaf_count.count_ones() as usize,
            "persisted tenant MMR peak count mismatch",
        )?;
        require(
            (leaf_count == 0 && last_record_hash.is_none())
                || (leaf_count > 0 && last_record_hash.is_some()),
            "persisted tenant MMR covered_up_to mismatch",
        )?;
        Ok(Self {
            tenant,
            leaf_count,
            mmr_size,
            peaks,
            last_record_hash,
        })
    }

    /// Retorna a raiz MMR atual obtida pelo empacotamento dos picos.
    pub fn root(&self) -> Hash {
        arkhe_verify_core::mmr::bag_peaks(self.leaf_count, &self.peaks)
    }

    /// Constrói o [`CheckpointBinding`] correspondente ao estado atual do tenant.
    pub fn checkpoint_binding(&self) -> Result<CheckpointBinding> {
        let covered_up_to = self.last_record_hash.ok_or(Error::Rejected("empty log"))?;
        let profile: Hash = hex::decode(PROFILE_DIGEST_HEX)
            .map_err(|_| Error::Rejected("profile hex"))?
            .try_into()
            .map_err(|_| Error::Rejected("profile length"))?;
        Ok(CheckpointBinding {
            tenant_id: self.tenant.to_string(),
            stream_id: "ritual-receipts-v1".into(),
            leaf_count: self.leaf_count,
            mmr_size: self.mmr_size,
            root: Digest32(self.root()),
            peaks: self.peaks.iter().copied().map(Digest32).collect(),
            profile_digest: Digest32(profile),
            covered_up_to: Digest32(covered_up_to),
        })
    }

    /// Anexa uma nova folha em O(log N), atualizando os picos e devolvendo a prova de
    /// inclusão e os nós pós-ordem recém-criados.
    pub fn append_leaf_incremental(&mut self, _record: Hash) -> Result<IncrementalAppend> {
        Err(Error::Rejected(
            "incremental MMR append interface pending implementation",
        ))
    }

    /// Calcula os índices de nós irmãos pós-ordem (`<= log2(N)`) necessários para gerar a
    /// prova de inclusão da folha em `position`.
    pub fn sibling_node_indices(&self, _position: u64) -> Result<Vec<(u64, &'static str)>> {
        Err(Error::Rejected(
            "incremental MMR sibling lookup interface pending implementation",
        ))
    }

    /// Monta a prova de inclusão `AKG-MMR-v2` em O(log N) para `position` a partir dos nós
    /// irmãos recuperados e dos picos atuais do tenant.
    pub fn proof_for_position(
        &self,
        _position: u64,
        _sibling_nodes: &BTreeMap<u64, Hash>,
    ) -> Result<InclusionProof> {
        Err(Error::Rejected(
            "incremental MMR proof_for_position interface pending implementation",
        ))
    }
}

/// Folha de recibo já persistida e commitada no PostgreSQL, pronta para atestação externa
/// no `arkhe-anchor-gateway` sem reter locks de banco de dados.
#[derive(Debug, Clone)]
pub struct PersistedReceiptLeaf {
    pub binding: CheckpointBinding,
    pub position: u64,
    pub record: Hash,
    pub proof: InclusionProof,
    pub receipt: Envelope,
    pub authorization: Envelope,
}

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
    pub proof: InclusionProof,
    pub receipt: Envelope,
    pub authorization: Envelope,
}

/// Resultado autenticado do `arkhe-anchor-gateway` contendo prova RFC 3161 CMS e
/// coassinaturas Ed25519 de testemunhas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCosignOutcome {
    pub timestamp_proof: TimestampProof,
    pub gen_time: u64,
    pub witness_signatures: Vec<WitnessCosignature>,
}

/// Cliente abstrato para solicitar carimbo de tempo RFC 3161 CMS e coassinaturas de
/// testemunhas ao `arkhe-anchor-gateway`.
#[async_trait]
pub trait RitualAnchorGateway: Send + Sync {
    async fn timestamp_and_cosign(
        &self,
        checkpoint_digest: [u8; 32],
        timestamp_imprint: [u8; 32],
        witness_domain: &[u8],
    ) -> Result<GatewayCosignOutcome>;
}

#[derive(Debug, Serialize)]
struct GatewayCosignRequestPayload {
    checkpoint_digest_hex: String,
    timestamp_imprint_hex: String,
    witness_domain_hex: String,
}

#[derive(Debug, Deserialize)]
struct GatewayCosignResponsePayload {
    timestamp_proof: AnchorTimestampProof,
    witness_signatures: Vec<AttestationWitness>,
}

/// Cliente HTTP autenticado (Bearer) para o endpoint `/v1/timestamp-and-cosign` do
/// `arkhe-anchor-gateway`.
#[derive(Debug, Clone)]
pub struct HttpRitualAnchorGateway {
    base_url: String,
    bearer_token: String,
    client: reqwest::Client,
}

impl HttpRitualAnchorGateway {
    pub fn new(base_url: impl Into<String>, bearer_token: impl Into<String>) -> Result<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let bearer_token = bearer_token.into();
        require(!base_url.is_empty(), "gateway url empty")?;
        require(
            !bearer_token.trim().is_empty(),
            "gateway bearer token empty",
        )?;
        let is_https = base_url.starts_with("https://");
        let is_loopback_http = base_url.starts_with("http://127.0.0.1:")
            || base_url.starts_with("http://localhost:")
            || base_url.starts_with("http://[::1]:");
        require(
            is_https || is_loopback_http,
            "gateway url must use https or loopback",
        )?;
        Ok(Self {
            base_url,
            bearer_token,
            client: reqwest::Client::new(),
        })
    }
}

#[async_trait]
impl RitualAnchorGateway for HttpRitualAnchorGateway {
    async fn timestamp_and_cosign(
        &self,
        checkpoint_digest: [u8; 32],
        timestamp_imprint: [u8; 32],
        witness_domain: &[u8],
    ) -> Result<GatewayCosignOutcome> {
        let endpoint = format!("{}/v1/timestamp-and-cosign", self.base_url);
        let payload = GatewayCosignRequestPayload {
            checkpoint_digest_hex: hex::encode(checkpoint_digest),
            timestamp_imprint_hex: hex::encode(timestamp_imprint),
            witness_domain_hex: hex::encode(witness_domain),
        };
        let resp = self
            .client
            .post(&endpoint)
            .bearer_auth(&self.bearer_token)
            .json(&payload)
            .send()
            .await
            .map_err(|_| Error::Rejected("anchor gateway request failed"))?;
        if !resp.status().is_success() {
            return Err(Error::Rejected("anchor gateway rejected request"));
        }
        let body: GatewayCosignResponsePayload = resp
            .json()
            .await
            .map_err(|_| Error::Rejected("invalid anchor gateway response"))?;
        let (timestamp_proof, gen_time) = match body.timestamp_proof {
            AnchorTimestampProof::Rfc3161Cms {
                tsa_id,
                token_der_hex,
                gen_time,
                message_imprint_hex,
            } => (
                TimestampProof::Rfc3161CmsToken {
                    tsa_id,
                    token_der_hex,
                    gen_time,
                    message_imprint_hex,
                },
                gen_time,
            ),
            AnchorTimestampProof::Rekor { .. } => {
                return Err(Error::Rejected(
                    "anchor gateway must return RFC 3161 CMS token",
                ));
            }
        };
        require(
            !body.witness_signatures.is_empty(),
            "empty witness signatures from gateway",
        )?;
        let mut witness_signatures = Vec::with_capacity(body.witness_signatures.len());
        for w in body.witness_signatures {
            let pk_bytes = hex::decode(&w.public_key_hex)
                .map_err(|_| Error::Rejected("invalid witness public_key_hex"))?;
            let public_key: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| Error::Rejected("invalid witness public key length"))?;
            witness_signatures.push(WitnessCosignature {
                public_key,
                signature_hex: w.signature_hex,
            });
        }
        Ok(GatewayCosignOutcome {
            timestamp_proof,
            gen_time,
            witness_signatures,
        })
    }
}

/// Assina um `SignedCheckpoint` usando tempo externo RFC 3161 CMS e coassinaturas de
/// testemunhas emitidos pelo `arkhe-anchor-gateway` (sem depender de `clock_timestamp()`).
pub async fn sign_and_attest_checkpoint<G: RitualAnchorGateway>(
    binding: &CheckpointBinding,
    log_id: Hash,
    checkpoint_key: &SigningKey,
    gateway: &G,
) -> Result<SignedCheckpoint> {
    // 1. Consulta inicial ao gateway para obter o instante externo autoritativo do TSA RFC 3161.
    let probe = gateway
        .timestamp_and_cosign(binding.root.0, binding.root.0, WITNESS_SIG_DOMAIN)
        .await?;
    require(probe.gen_time > 0, "gateway returned zero timestamp")?;

    // 2. Constrói e assina o checkpoint com `issued_at` vinculado ao `gen_time` externo do TSA.
    let mut checkpoint =
        SignedCheckpoint::from_binding(binding, log_id, probe.gen_time, String::new());
    checkpoint.signature_hex =
        hex::encode(checkpoint_key.sign(&checkpoint.signing_bytes()).to_bytes());

    // 3. Solicita o carimbo RFC 3161 CMS final e as coassinaturas k-of-n sobre o checkpoint assinado.
    let attested = gateway
        .timestamp_and_cosign(
            checkpoint.checkpoint_digest(),
            checkpoint.timestamp_imprint(),
            WITNESS_SIG_DOMAIN,
        )
        .await?;
    require(
        !attested.witness_signatures.is_empty(),
        "gateway returned empty witness signatures",
    )?;
    require(
        matches!(
            attested.timestamp_proof,
            TimestampProof::Rfc3161CmsToken { .. }
        ),
        "gateway must return RFC 3161 CMS timestamp proof",
    )?;
    checkpoint.witness_signatures = attested.witness_signatures;
    checkpoint.timestamp_proof = Some(attested.timestamp_proof);
    Ok(checkpoint)
}

/// Persiste a folha de recibo e atualiza o estado MMR incremental do tenant em uma
/// transação curta com lock `FOR UPDATE` por tenant, liberando o banco antes da atestação
/// externa no gateway.
pub async fn persist_receipt_leaf(
    _pool: &PgPool,
    _tenant: Uuid,
    _effect: Hash,
    _audit_key: &VerifyingKey,
) -> Result<PersistedReceiptLeaf> {
    Err(Error::Rejected(
        "persist_receipt_leaf interface pending implementation",
    ))
}

/// Atesta no `arkhe-anchor-gateway` um recibo já persistido e commitado, sem manter
/// transação ou lock de banco de dados aberto durante o RPC externo.
pub async fn attest_persisted_receipt<G: RitualAnchorGateway>(
    persisted: PersistedReceiptLeaf,
    log_id: Hash,
    checkpoint_key: &SigningKey,
    gateway: &G,
) -> Result<InclusionPackage> {
    let checkpoint =
        sign_and_attest_checkpoint(&persisted.binding, log_id, checkpoint_key, gateway).await?;
    Ok(InclusionPackage {
        checkpoint,
        position: persisted.position,
        record: persisted.record,
        proof: persisted.proof,
        receipt: persisted.receipt,
        authorization: persisted.authorization,
    })
}

/// Experimental SQL-backed append log, with serialization shared with admission.
/// Host must protect DB permissions; checkpoint time and witness cosignatures are
/// sourced from `arkhe-anchor-gateway` (RFC 3161 CMS + Ed25519 witness quorum).
pub async fn append_receipt<G: RitualAnchorGateway>(
    pool: &PgPool,
    tenant: Uuid,
    effect: Hash,
    log_id: Hash,
    checkpoint_key: &SigningKey,
    audit_key: &VerifyingKey,
    gateway: &G,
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
    let mmr = Mmr::from_raw_leaves(&leaves);
    let root = mmr.root();
    let proof = mmr
        .generate_proof(target)
        .map_err(|_| Error::Rejected("MMR proof failed"))?;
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
    let checkpoint = sign_and_attest_checkpoint(&binding, log_id, checkpoint_key, gateway).await?;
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
        package.checkpoint.leaf_count <= 100_000
            && package.proof.hashes.len() <= 128
            && package.proof.total_leaves == package.checkpoint.leaf_count
            && package.proof.leaf_index == package.position,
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
    verify_inclusion_proof_bytes_checked(&package.record, &package.proof, &package.checkpoint.root)
        .map_err(|_| Error::Rejected("inclusion root mismatch"))?;
    Ok(())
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
    use arkhe_verify_core::release_keyset::message_with_domain;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{TimestampAuthorityTrust, WitnessQuorumTrust};
    use std::collections::BTreeMap;

    struct MockRitualGateway {
        witness_keys: Vec<SigningKey>,
        tsa_leaf_seed: [u8; 32],
        tsa_leaf_der: Vec<u8>,
        gen_time: u64,
        fail: bool,
    }

    #[async_trait]
    impl RitualAnchorGateway for MockRitualGateway {
        async fn timestamp_and_cosign(
            &self,
            checkpoint_digest: [u8; 32],
            timestamp_imprint: [u8; 32],
            witness_domain: &[u8],
        ) -> Result<GatewayCosignOutcome> {
            if self.fail {
                return Err(Error::Rejected("gateway unavailable"));
            }
            let cms_der = build_rfc3161_cms_token_from_seed(
                &timestamp_imprint,
                77,
                self.gen_time,
                &self.tsa_leaf_seed,
                std::slice::from_ref(&self.tsa_leaf_der),
            )
            .map_err(|_| Error::Rejected("cms build failed"))?;
            let msg = message_with_domain(witness_domain, &checkpoint_digest);
            let witness_signatures = self
                .witness_keys
                .iter()
                .map(|k| WitnessCosignature {
                    public_key: k.verifying_key().to_bytes(),
                    signature_hex: hex::encode(k.sign(&msg).to_bytes()),
                })
                .collect();
            Ok(GatewayCosignOutcome {
                timestamp_proof: TimestampProof::Rfc3161CmsToken {
                    tsa_id: "tsa-ritual-test".into(),
                    token_der_hex: hex::encode(cms_der),
                    gen_time: self.gen_time,
                    message_imprint_hex: hex::encode(timestamp_imprint),
                },
                gen_time: self.gen_time,
                witness_signatures,
            })
        }
    }

    #[tokio::test]
    async fn sign_and_attest_checkpoint_uses_gateway_cms_and_witness_quorum() {
        let root_seed = [0x51u8; 32];
        let leaf_seed = [0x52u8; 32];
        let (root_der, leaf_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).unwrap();
        let w1 = SigningKey::from_bytes(&[0x61u8; 32]);
        let w2 = SigningKey::from_bytes(&[0x62u8; 32]);
        let w3 = SigningKey::from_bytes(&[0x63u8; 32]);
        let gw = MockRitualGateway {
            witness_keys: vec![w1.clone(), w2.clone()],
            tsa_leaf_seed: leaf_seed,
            tsa_leaf_der: leaf_der,
            gen_time: 1_750,
            fail: false,
        };

        let leaf = Digest32([0x11u8; 32]);
        let snapshot = rebuild(&[leaf]).unwrap();
        let profile: Hash = hex::decode(PROFILE_DIGEST_HEX).unwrap().try_into().unwrap();
        let binding = CheckpointBinding {
            tenant_id: "tenant-ritual".into(),
            stream_id: "ritual-receipts-v1".into(),
            leaf_count: snapshot.leaf_count,
            mmr_size: snapshot.mmr_size,
            root: snapshot.root,
            peaks: snapshot.peaks,
            profile_digest: Digest32(profile),
            covered_up_to: leaf,
        };
        let log_id = [0x21u8; 32];
        let cp_key = SigningKey::from_bytes(&[0x20u8; 32]);

        let checkpoint = sign_and_attest_checkpoint(&binding, log_id, &cp_key, &gw)
            .await
            .expect("gateway attestation must succeed");
        assert_eq!(checkpoint.issued_at, 1_750);
        assert_eq!(checkpoint.witness_signatures.len(), 2);
        assert!(matches!(
            checkpoint.timestamp_proof,
            Some(TimestampProof::Rfc3161CmsToken { .. })
        ));

        let trust = CheckpointTrust {
            log_id,
            public_key: cp_key.verifying_key().to_bytes(),
            tenant_id: "tenant-ritual".into(),
            stream_id: "ritual-receipts-v1".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1_000,
            latest_issued_at: 3_000,
            rotated_keys: vec![],
            witness_quorum: Some(WitnessQuorumTrust {
                witness_public_keys: vec![
                    w1.verifying_key().to_bytes(),
                    w2.verifying_key().to_bytes(),
                    w3.verifying_key().to_bytes(),
                ],
                threshold: 2,
            }),
            timestamp_trust: None,
            timestamp_authority: Some(TimestampAuthorityTrust {
                trusted_authorities: BTreeMap::new(),
                pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_der)],
                max_skew_secs: 60,
                required: true,
                require_rfc3161_cms: true,
            }),
        };
        checkpoint
            .verify(&binding, &trust)
            .expect("offline verification with witness quorum + X.509 RFC 3161 CMS must succeed");

        let failing_gw = MockRitualGateway { fail: true, ..gw };
        assert!(
            sign_and_attest_checkpoint(&binding, log_id, &cp_key, &failing_gw)
                .await
                .is_err()
        );
    }

    #[test]
    fn http_ritual_anchor_gateway_rejects_empty_token_and_plain_http() {
        assert!(HttpRitualAnchorGateway::new("https://gw.example", "").is_err());
        assert!(HttpRitualAnchorGateway::new("http://gw.example:8080", "tok").is_err());
        assert!(HttpRitualAnchorGateway::new("https://gw.example", "tok").is_ok());
        assert!(HttpRitualAnchorGateway::new("http://127.0.0.1:8080", "tok").is_ok());
    }
}
