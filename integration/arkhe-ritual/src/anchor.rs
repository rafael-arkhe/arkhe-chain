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
use arkhe_verify_core::mmr::{
    bag_peaks, leaf_hash, mountain_layout, node_hash, verify_inclusion_proof_bytes_checked,
    InclusionProof, AKG_MMR_V2_PROFILE_ID,
};
use arkhe_verify_core::release_keyset::{admit_with_domain, DelegateSignature};
use arkhe_verify_core::rfc3161::verify_rfc3161_cms_token;
use arkhe_wormgraph::{
    anchor::{
        CheckpointTrust, SignedCheckpoint, TimestampProof, WitnessCosignature, WitnessQuorumTrust,
        WITNESS_SIG_DOMAIN,
    },
    regenerate::{CheckpointBinding, PROFILE_DIGEST_HEX},
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

/// Timeout padrão de conexão TCP/TLS ao `arkhe-anchor-gateway`.
pub const DEFAULT_GATEWAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout padrão total de requisição ao `arkhe-anchor-gateway`.
pub const DEFAULT_GATEWAY_TIMEOUT: Duration = Duration::from_secs(15);
/// Tamanho máximo aceito para o corpo JSON retornado pelo `arkhe-anchor-gateway` (1 MiB).
pub const MAX_GATEWAY_RESPONSE_BYTES: usize = 1024 * 1024;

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
        bag_peaks(self.leaf_count, &self.peaks)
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
    pub fn append_leaf_incremental(&mut self, record: Hash) -> Result<IncrementalAppend> {
        require(self.leaf_count < 100_000, "log export limit")?;
        let prev_leaf_count = self.leaf_count;
        let prev_mmr_size = self.mmr_size;
        let merges = prev_leaf_count.trailing_ones() as usize;
        require(
            self.peaks.len() == prev_leaf_count.count_ones() as usize && self.peaks.len() >= merges,
            "persisted tenant MMR peak count mismatch",
        )?;

        let remaining_count = self.peaks.len() - merges;
        let mut hashes = Vec::with_capacity(merges + remaining_count);
        let mut directions = Vec::with_capacity(merges + remaining_count);
        let mut new_nodes = Vec::with_capacity(1 + merges);

        let mut current = leaf_hash(&record);
        let mut next_node_index = prev_mmr_size;
        new_nodes.push((next_node_index, current));
        next_node_index += 1;

        for k in 0..merges {
            let left_sibling = self.peaks[self.peaks.len() - 1 - k];
            hashes.push(left_sibling);
            directions.push("left".to_string());
            current = node_hash(&left_sibling, &current);
            new_nodes.push((next_node_index, current));
            next_node_index += 1;
        }

        let mut new_peaks = Vec::with_capacity(remaining_count + 1);
        for (peak_idx, &peak) in self.peaks[..remaining_count].iter().enumerate() {
            new_peaks.push(peak);
            hashes.push(peak);
            directions.push(format!("bag_peak_{peak_idx}"));
        }
        new_peaks.push(current);

        let total_leaves = prev_leaf_count
            .checked_add(1)
            .ok_or(Error::Rejected("MMR leaf count overflow"))?;
        let root = bag_peaks(total_leaves, &new_peaks);
        let proof = InclusionProof {
            profile: AKG_MMR_V2_PROFILE_ID.to_string(),
            leaf_index: prev_leaf_count,
            total_leaves,
            hashes,
            directions,
        };

        self.leaf_count = total_leaves;
        self.mmr_size = next_node_index;
        self.peaks = new_peaks;
        self.last_record_hash = Some(record);

        Ok(IncrementalAppend {
            position: prev_leaf_count,
            root,
            proof,
            new_nodes,
        })
    }

    /// Calcula os índices de nós irmãos pós-ordem (`<= log2(N)`) necessários para gerar a
    /// prova de inclusão da folha em `position`.
    pub fn sibling_node_indices(&self, position: u64) -> Result<Vec<(u64, &'static str)>> {
        require(position < self.leaf_count, "proof position out of range")?;
        let layout = mountain_layout(self.leaf_count);
        let mut mountain_offset = 0u64;
        let mut target_mountain_offset = 0u64;
        let mut target_height = 0u32;
        let mut local_leaf_idx = 0u64;
        let mut found = false;

        for (start_leaf, size, height) in layout {
            if position >= start_leaf && position - start_leaf < size {
                target_mountain_offset = mountain_offset;
                target_height = height;
                local_leaf_idx = position - start_leaf;
                found = true;
                break;
            }
            mountain_offset += (1u64 << (height + 1)) - 1;
        }
        require(found, "proof position mountain not found")?;

        let mut siblings = Vec::with_capacity(target_height as usize);
        let mut offset = target_mountain_offset;
        for h in (1..=target_height).rev() {
            let child_nodes = (1u64 << h) - 1;
            let go_right = ((local_leaf_idx >> (h - 1)) & 1) == 1;
            if go_right {
                siblings.push((offset + child_nodes - 1, "left"));
                offset += child_nodes;
            } else {
                siblings.push((offset + 2 * child_nodes - 1, "right"));
            }
        }
        siblings.reverse();
        Ok(siblings)
    }

    /// Monta a prova de inclusão `AKG-MMR-v2` em O(log N) para `position` a partir dos nós
    /// irmãos recuperados e dos picos atuais do tenant.
    pub fn proof_for_position(
        &self,
        position: u64,
        sibling_nodes: &BTreeMap<u64, Hash>,
    ) -> Result<InclusionProof> {
        require(position < self.leaf_count, "proof position out of range")?;
        let layout = mountain_layout(self.leaf_count);
        require(
            self.peaks.len() == layout.len(),
            "persisted tenant MMR peak count mismatch",
        )?;
        let mut target_peak_idx = None;
        for (i, &(start_leaf, size, _)) in layout.iter().enumerate() {
            if position >= start_leaf && position - start_leaf < size {
                target_peak_idx = Some(i);
                break;
            }
        }
        let target_peak_idx =
            target_peak_idx.ok_or(Error::Rejected("proof position mountain not found"))?;

        let siblings = self.sibling_node_indices(position)?;
        let mut hashes = Vec::with_capacity(siblings.len() + self.peaks.len().saturating_sub(1));
        let mut directions =
            Vec::with_capacity(siblings.len() + self.peaks.len().saturating_sub(1));

        for (node_idx, dir) in siblings {
            let hash = sibling_nodes
                .get(&node_idx)
                .copied()
                .ok_or(Error::Rejected("missing persisted MMR sibling node"))?;
            hashes.push(hash);
            directions.push(dir.to_string());
        }
        for (i, &peak) in self.peaks.iter().enumerate() {
            if i != target_peak_idx {
                hashes.push(peak);
                directions.push(format!("bag_peak_{i}"));
            }
        }

        Ok(InclusionProof {
            profile: AKG_MMR_V2_PROFILE_ID.to_string(),
            leaf_index: position,
            total_leaves: self.leaf_count,
            hashes,
            directions,
        })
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

fn is_forbidden_link_local_or_metadata_ip(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local(),
        Ok(std::net::IpAddr::V6(v6)) => {
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            let is_v4_embedded = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && (segs[5] == 0xffff || segs[5] == 0);
            is_v4_embedded && (segs[6] >> 8) == 169 && (segs[6] & 0xff) == 254
        }
        Err(_) => false,
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn validate_gateway_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidEndpointUrl("gateway url empty".into()));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| Error::InvalidEndpointUrl(format!("invalid gateway url: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::InvalidEndpointUrl(
            "gateway url must not contain userinfo".into(),
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(Error::InvalidEndpointUrl(
            "gateway url must use https or loopback http".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::InvalidEndpointUrl("gateway url missing host".into()))?;
    if is_forbidden_link_local_or_metadata_ip(host) {
        return Err(Error::InvalidEndpointUrl(
            "gateway url targets forbidden link-local or metadata address".into(),
        ));
    }
    if scheme == "http" && !is_loopback_host(host) {
        return Err(Error::InvalidEndpointUrl(
            "gateway url must use https or loopback".into(),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

async fn read_gateway_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(Error::ResponseTooLarge { max_bytes });
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| Error::Rejected("invalid anchor gateway response"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(Error::ResponseTooLarge { max_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl HttpRitualAnchorGateway {
    pub fn new(base_url: impl Into<String>, bearer_token: impl Into<String>) -> Result<Self> {
        let base_url = validate_gateway_url(&base_url.into())?;
        let bearer_token = bearer_token.into();
        require(
            !bearer_token.trim().is_empty(),
            "gateway bearer token empty",
        )?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_GATEWAY_CONNECT_TIMEOUT)
            .timeout(DEFAULT_GATEWAY_TIMEOUT)
            .build()
            .map_err(|_| Error::Rejected("failed to build anchor gateway http client"))?;
        Ok(Self {
            base_url,
            bearer_token,
            client,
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
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            self.client
                .post(&endpoint)
                .bearer_auth(&self.bearer_token)
                .json(&payload),
            |builder, name| {
                builder
                    .try_clone()
                    .and_then(|cloned| cloned.build().ok())
                    .is_some_and(|built| built.headers().contains_key(name))
            },
            |builder, name, value| builder.header(name, value),
        );
        let resp = req
            .send()
            .await
            .map_err(|_| Error::Rejected("anchor gateway request failed"))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(Error::RedirectRejected(status.as_u16()));
        }
        if !status.is_success() {
            return Err(Error::Rejected("anchor gateway rejected request"));
        }
        let body_bytes = read_gateway_body_bounded(resp, MAX_GATEWAY_RESPONSE_BYTES).await?;
        let body: GatewayCosignResponsePayload = serde_json::from_slice(&body_bytes)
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
    pool: &PgPool,
    tenant: Uuid,
    effect: Hash,
    audit_key: &VerifyingKey,
) -> Result<PersistedReceiptLeaf> {
    let mut tx = crate::store::begin_tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO ritual_tenant_mmr_state(tenant) VALUES($1) ON CONFLICT(tenant) DO NOTHING",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    let state_row = sqlx::query(
        "SELECT leaf_count, mmr_size, peaks, last_record_hash FROM ritual_tenant_mmr_state WHERE tenant=$1 FOR UPDATE",
    )
    .bind(tenant)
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

    let raw_leaf_count: i64 = state_row.get("leaf_count");
    let raw_mmr_size: i64 = state_row.get("mmr_size");
    require(
        raw_leaf_count >= 0 && raw_mmr_size >= 0,
        "negative persisted tenant MMR counters",
    )?;
    let raw_peaks: Vec<Vec<u8>> = state_row.get("peaks");
    let mut peaks = Vec::with_capacity(raw_peaks.len());
    for p in raw_peaks {
        let h: Hash = p
            .try_into()
            .map_err(|_| Error::Rejected("persisted peak digest length"))?;
        peaks.push(h);
    }
    let last_record_hash: Option<Hash> =
        match state_row.get::<Option<Vec<u8>>, _>("last_record_hash") {
            Some(bytes) => Some(
                bytes
                    .try_into()
                    .map_err(|_| Error::Rejected("persisted covered_up_to digest length"))?,
            ),
            None => None,
        };
    let mut state = TenantMmrState::from_persisted(
        tenant,
        raw_leaf_count as u64,
        raw_mmr_size as u64,
        peaks,
        last_record_hash,
    )?;

    let existing = sqlx::query(
        "SELECT position, record_hash FROM ritual_log_leaves WHERE tenant=$1 AND effect=$2",
    )
    .bind(tenant)
    .bind(effect.as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let (position, proof) = if let Some(existing_row) = existing {
        let raw_pos: i64 = existing_row.get("position");
        require(raw_pos >= 0, "negative stored leaf position")?;
        let position = raw_pos as u64;
        let stored_hash: Hash = existing_row
            .get::<Vec<u8>, _>("record_hash")
            .try_into()
            .map_err(|_| Error::Rejected("log digest length"))?;
        require(stored_hash == record, "stored receipt hash mismatch")?;

        let needed = state.sibling_node_indices(position)?;
        let mut sibling_nodes = BTreeMap::new();
        if !needed.is_empty() {
            let needed_indices: Vec<i64> = needed.iter().map(|&(idx, _)| idx as i64).collect();
            let node_rows = sqlx::query(
                "SELECT node_index, node_hash FROM ritual_log_mmr_nodes WHERE tenant=$1 AND node_index = ANY($2)",
            )
            .bind(tenant)
            .bind(&needed_indices)
            .fetch_all(&mut *tx)
            .await?;
            for nr in node_rows {
                let idx: i64 = nr.get("node_index");
                let h: Hash = nr
                    .get::<Vec<u8>, _>("node_hash")
                    .try_into()
                    .map_err(|_| Error::Rejected("MMR node digest length"))?;
                sibling_nodes.insert(idx as u64, h);
            }
        }
        let proof = state.proof_for_position(position, &sibling_nodes)?;
        (position, proof)
    } else {
        let appended = state.append_leaf_incremental(record)?;
        sqlx::query(
            "INSERT INTO ritual_log_leaves(tenant,position,effect,record_hash) VALUES($1,$2,$3,$4)",
        )
        .bind(tenant)
        .bind(appended.position as i64)
        .bind(effect.as_slice())
        .bind(record.as_slice())
        .execute(&mut *tx)
        .await?;

        let node_indices: Vec<i64> = appended
            .new_nodes
            .iter()
            .map(|&(idx, _)| idx as i64)
            .collect();
        let node_hashes: Vec<Vec<u8>> = appended
            .new_nodes
            .iter()
            .map(|&(_, h)| h.to_vec())
            .collect();
        sqlx::query(
            "INSERT INTO ritual_log_mmr_nodes(tenant,node_index,node_hash) SELECT $1, idx, h FROM UNNEST($2::bigint[], $3::bytea[]) AS t(idx, h)",
        )
        .bind(tenant)
        .bind(&node_indices)
        .bind(&node_hashes)
        .execute(&mut *tx)
        .await?;

        let updated_peaks: Vec<Vec<u8>> = state.peaks.iter().map(|p| p.to_vec()).collect();
        sqlx::query(
            "UPDATE ritual_tenant_mmr_state SET leaf_count=$2, mmr_size=$3, peaks=$4, last_record_hash=$5 WHERE tenant=$1",
        )
        .bind(tenant)
        .bind(state.leaf_count as i64)
        .bind(state.mmr_size as i64)
        .bind(&updated_peaks)
        .bind(record.as_slice())
        .execute(&mut *tx)
        .await?;

        (appended.position, appended.proof)
    };

    let binding = state.checkpoint_binding()?;
    tx.commit().await?;

    Ok(PersistedReceiptLeaf {
        binding,
        position,
        record,
        proof,
        receipt: signed,
        authorization,
    })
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

/// Persiste o recibo no log MMR incremental por tenant (em O(log N) e com lock `FOR UPDATE`
/// isolado por tenant) e solicita a atestação externa no `arkhe-anchor-gateway` após o commit.
pub async fn append_receipt<G: RitualAnchorGateway>(
    pool: &PgPool,
    tenant: Uuid,
    effect: Hash,
    log_id: Hash,
    checkpoint_key: &SigningKey,
    audit_key: &VerifyingKey,
    gateway: &G,
) -> Result<InclusionPackage> {
    let persisted = persist_receipt_leaf(pool, tenant, effect, audit_key).await?;
    attest_persisted_receipt(persisted, log_id, checkpoint_key, gateway).await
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
    use arkhe_verify_core::mmr::Mmr;
    use arkhe_verify_core::release_keyset::message_with_domain;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{TimestampAuthorityTrust, WitnessQuorumTrust};
    use arkhe_wormgraph::regenerate::rebuild;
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

    #[tokio::test]
    async fn http_ritual_anchor_gateway_rejects_redirect_and_oversized_response() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        // 1. Rejeita URLs com userinfo ou endereços link-local/metadata.
        for bad_url in [
            "https://user:pass@gw.example",
            "https://169.254.169.254",
            "http://169.254.169.254:8080",
            "http://[fe80::1]:8080",
            "http://[::ffff:169.254.169.254]:8080",
        ] {
            assert!(
                matches!(
                    HttpRitualAnchorGateway::new(bad_url, "tok"),
                    Err(Error::InvalidEndpointUrl(_))
                ),
                "deve rejeitar URL de gateway insegura: {bad_url}"
            );
        }

        // 2. Rejeita redirect HTTP 302 sem seguir para servidor externo.
        let evil_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let evil_addr = evil_listener.local_addr().unwrap();
        evil_listener.set_nonblocking(true).unwrap();
        let evil_hit = Arc::new(AtomicBool::new(false));
        let evil_hit_flag = Arc::clone(&evil_hit);
        let evil_done = Arc::new(AtomicBool::new(false));
        let evil_done_flag = Arc::clone(&evil_done);
        let evil_thread = std::thread::spawn(move || {
            while !evil_done_flag.load(Ordering::SeqCst) {
                if let Ok((mut sock, _)) = evil_listener.accept() {
                    evil_hit_flag.store(true, Ordering::SeqCst);
                    let _ = sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_thread = std::thread::spawn(move || {
            let (mut sock, _) = redirect_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/hijack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).unwrap();
        });

        let gw = HttpRitualAnchorGateway::new(format!("http://{redirect_addr}"), "tok").unwrap();
        let redirect_err = gw
            .timestamp_and_cosign([0x11u8; 32], [0x22u8; 32], WITNESS_SIG_DOMAIN)
            .await
            .expect_err("redirect 302 deve falhar fechado");
        redirect_thread.join().unwrap();
        evil_done.store(true, Ordering::SeqCst);
        evil_thread.join().unwrap();
        assert!(
            matches!(redirect_err, Error::RedirectRejected(302)),
            "esperado RedirectRejected(302), obtido: {redirect_err:?}"
        );
        assert!(
            !evil_hit.load(Ordering::SeqCst),
            "Policy::none() não pode seguir redirect"
        );

        // 3. Rejeita corpo acima de MAX_GATEWAY_RESPONSE_BYTES.
        let big_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        let big_thread = std::thread::spawn(move || {
            let (mut sock, _) = big_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let oversized_len = MAX_GATEWAY_RESPONSE_BYTES + 64;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes());
            let chunk = vec![b' '; 64 * 1024];
            let mut remaining = oversized_len;
            while remaining > 0 {
                let to_write = remaining.min(chunk.len());
                if sock.write_all(&chunk[..to_write]).is_err() {
                    break;
                }
                remaining -= to_write;
            }
        });

        let big_gw = HttpRitualAnchorGateway::new(format!("http://{big_addr}"), "tok").unwrap();
        let big_err = big_gw
            .timestamp_and_cosign([0x33u8; 32], [0x44u8; 32], WITNESS_SIG_DOMAIN)
            .await
            .expect_err("resposta acima de MAX_GATEWAY_RESPONSE_BYTES deve falhar fechado");
        let _ = big_thread.join();
        assert!(
            matches!(
                big_err,
                Error::ResponseTooLarge {
                    max_bytes: MAX_GATEWAY_RESPONSE_BYTES
                }
            ),
            "esperado ResponseTooLarge, obtido: {big_err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_ritual_anchor_gateway_propagates_w3c_trace_headers() {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tracing::Instrument;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-ritual-gateway-test", "info").await;
            })
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock anchor gateway");
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let captured_clone = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&raw);
            let head = text.split("\r\n\r\n").next().unwrap_or("");
            let mut headers = HashMap::new();
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            *captured_clone.lock().unwrap() = headers;

            let pk_hex = "aa".repeat(32);
            let sig_hex = "bb".repeat(64);
            let body = format!(
                r#"{{"timestamp_proof":{{"kind":"rfc3161_cms","tsa_id":"tsa-mock","token_der_hex":"3003020101","gen_time":1700000000,"message_imprint_hex":"{}"}},"witness_signatures":[{{"public_key_hex":"{pk_hex}","signature_hex":"{sig_hex}"}}]}}"#,
                "22".repeat(32)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });

        let gw = HttpRitualAnchorGateway::new(format!("http://{addr}"), "gateway-tok").unwrap();
        let expected_trace_id = "1234567890abcdef1234567890abcdef";
        let expected_tracestate = "arkhe=ritual-gateway";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("arkhe_ritual.anchor.timestamp_and_cosign");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let outcome = gw
            .timestamp_and_cosign([0x11u8; 32], [0x22u8; 32], WITNESS_SIG_DOMAIN)
            .instrument(span)
            .await
            .expect("timestamp_and_cosign deve suceder");
        assert_eq!(outcome.gen_time, 1_700_000_000);
        assert_eq!(outcome.witness_signatures.len(), 1);
        server.await.unwrap();

        let headers = captured.lock().unwrap();
        let tp = headers.get("traceparent").cloned().unwrap_or_default();
        assert!(
            tp.starts_with(&format!("00-{expected_trace_id}-")),
            "HttpRitualAnchorGateway::timestamp_and_cosign deve propagar traceparent W3C, obtido: {tp:?}"
        );
        assert_eq!(
            headers.get("tracestate").map(String::as_str),
            Some(expected_tracestate),
            "HttpRitualAnchorGateway::timestamp_and_cosign deve propagar tracestate W3C"
        );
    }

    #[test]
    fn tenant_mmr_state_matches_full_rebuild_and_proofs_bit_for_bit() {
        let tenant = Uuid::new_v4();
        let mut state = TenantMmrState::empty(tenant);
        let mut nodes = BTreeMap::new();
        let mut records = Vec::new();
        let mut raw_leaves = Vec::new();

        for i in 0..65u64 {
            let mut rec = [0u8; 32];
            rec[..8].copy_from_slice(&i.to_le_bytes());
            rec[8..16].copy_from_slice(&(i.wrapping_mul(31) ^ 0xA5A5).to_le_bytes());

            let appended = state.append_leaf_incremental(rec).unwrap();
            assert_eq!(appended.position, i);
            for (idx, h) in appended.new_nodes {
                assert!(nodes.insert(idx, h).is_none());
            }

            records.push(Digest32(rec));
            raw_leaves.push(rec.to_vec());

            let rebuilt = rebuild(&records).unwrap();
            let full_mmr = Mmr::from_raw_leaves(&raw_leaves);

            assert_eq!(state.leaf_count, rebuilt.leaf_count);
            assert_eq!(state.mmr_size, rebuilt.mmr_size);
            assert_eq!(appended.root, rebuilt.root.0);
            assert_eq!(state.root(), full_mmr.root());
            assert_eq!(
                state
                    .peaks
                    .iter()
                    .copied()
                    .map(Digest32)
                    .collect::<Vec<_>>(),
                rebuilt.peaks
            );

            let full_latest_proof = full_mmr.generate_proof(i as usize).unwrap();
            assert_eq!(appended.proof, full_latest_proof);
            verify_inclusion_proof_bytes_checked(&rec, &appended.proof, &appended.root).unwrap();

            // Verifica paridade de proof_for_position para todas as posições históricas em
            // fronteiras representativas.
            if i < 16 || i == 31 || i == 32 || i == 63 || i == 64 {
                for pos in 0..=i {
                    let needed = state.sibling_node_indices(pos).unwrap();
                    let mut subset = BTreeMap::new();
                    for (idx, _) in needed {
                        subset.insert(idx, nodes[&idx]);
                    }
                    let hist_proof = state.proof_for_position(pos, &subset).unwrap();
                    let full_hist_proof = full_mmr.generate_proof(pos as usize).unwrap();
                    assert_eq!(
                        hist_proof,
                        full_hist_proof,
                        "divergência de prova na posição {pos} para total_leaves={}",
                        i + 1
                    );
                    verify_inclusion_proof_bytes_checked(
                        &records[pos as usize].0,
                        &hist_proof,
                        &appended.root,
                    )
                    .unwrap();
                }
            }
        }
    }
}
