use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
pub use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub mod citation;
pub mod decoder;
pub mod ncm_harness;
pub mod retrieval;
pub mod vq_tokenv;

const SNAPSHOT_CHECKPOINT_DOMAIN: &[u8] = b"AKG:RAG:SNAPSHOT-CHECKPOINT:v1\0";

/// A pinned Ed25519 verifying key trusted to sign immutable corpus snapshot checkpoints.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedSnapshotKey {
    pub key_id: String,
    pub public_key: [u8; 32],
}

/// Signed checkpoint binding a tenant's immutable corpus MMR root and leaf count
/// to a pinned snapshot authority key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSnapshotCheckpoint {
    pub tenant_id: String,
    pub snapshot_id: String,
    pub leaf_count: usize,
    pub root: [u8; 32],
    pub issued_at: u64,
    pub key_id: String,
    pub signature_hex: String,
}

impl SignedSnapshotCheckpoint {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = SNAPSHOT_CHECKPOINT_DOMAIN.to_vec();
        // Deterministic canonical JSON with alphabetically sorted keys.
        let payload = serde_json::json!({
            "issued_at": self.issued_at,
            "key_id": &self.key_id,
            "leaf_count": self.leaf_count,
            "root_hex": hex::encode(self.root),
            "snapshot_id": &self.snapshot_id,
            "tenant_id": &self.tenant_id,
        });
        out.extend_from_slice(payload.to_string().as_bytes());
        out
    }

    pub fn sign(
        tenant_id: impl Into<String>,
        snapshot_id: impl Into<String>,
        leaf_count: usize,
        root: [u8; 32],
        issued_at: u64,
        key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<Self, &'static str> {
        let tenant_id = tenant_id.into();
        let snapshot_id = snapshot_id.into();
        let key_id = key_id.into();
        if tenant_id.trim().is_empty()
            || snapshot_id.trim().is_empty()
            || key_id.trim().is_empty()
            || leaf_count == 0
            || root == [0u8; 32]
        {
            return Err("invalid snapshot checkpoint parameters");
        }
        let mut checkpoint = Self {
            tenant_id,
            snapshot_id,
            leaf_count,
            root,
            issued_at,
            key_id,
            signature_hex: String::new(),
        };
        let sig = signing_key.sign(&checkpoint.signing_bytes());
        checkpoint.signature_hex = hex::encode(sig.to_bytes());
        Ok(checkpoint)
    }

    /// Verify that this checkpoint commits to a non-zero MMR root for `expected_tenant`
    /// and `expected_leaf_count` and carries a strict Ed25519 signature from one of
    /// `pinned_keys`.
    pub fn verify(
        &self,
        expected_tenant: &str,
        expected_leaf_count: usize,
        pinned_keys: &[PinnedSnapshotKey],
    ) -> Result<(), &'static str> {
        if pinned_keys.is_empty() || self.root == [0u8; 32] {
            return Err("unauthenticated MMR root");
        }
        if self.tenant_id.trim().is_empty()
            || self.snapshot_id.trim().is_empty()
            || self.key_id.trim().is_empty()
        {
            return Err("invalid snapshot checkpoint metadata");
        }
        if self.tenant_id != expected_tenant {
            return Err("snapshot checkpoint tenant mismatch");
        }
        if self.leaf_count == 0 || self.leaf_count != expected_leaf_count {
            return Err("snapshot checkpoint leaf count mismatch");
        }
        let pinned = pinned_keys
            .iter()
            .find(|k| k.key_id == self.key_id)
            .ok_or("untrusted snapshot checkpoint key")?;
        if pinned.public_key == [0u8; 32] {
            return Err("untrusted snapshot checkpoint key");
        }
        let vk = VerifyingKey::from_bytes(&pinned.public_key)
            .map_err(|_| "invalid snapshot checkpoint public key")?;
        if vk.is_weak() {
            return Err("weak snapshot checkpoint public key");
        }
        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|_| "invalid snapshot checkpoint signature")?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "invalid snapshot checkpoint signature")?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&self.signing_bytes(), &sig)
            .map_err(|_| "invalid snapshot checkpoint signature")
    }
}

#[derive(Debug, Clone)]
pub struct Citation {
    pub source_ref: Digest32,
    pub chunk_digest: Digest32,
}

#[derive(Debug, Clone)]
pub struct RagResponse {
    pub answer_digest: Digest32,
    pub citations: Vec<Citation>,
    pub grounded: bool,
}

fn response_pair(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    grounded: bool,
    note: Option<&str>,
) -> (RagResponse, WorkerExecutionRecord) {
    let input_digest = Digest32::blake3(b"AKG:RAG:QUERY:v0\0", query);
    let answer_digest = Digest32::blake3(b"AKG:RAG:ANSWER:v0\0", answer);
    let refs = citations.iter().map(|c| c.source_ref).collect();
    let verifier = arkhe_agi_invariant_plane::VerifyCoreBackend::new();
    let formal_invariant_proof = arkhe_cognition_sdk::invariant::AgiInvariantVerifier::check_state(
        &verifier,
        &arkhe_cognition_sdk::invariant::AgiStateInput {
            safety_e6: if grounded { 950_000 } else { 800_000 },
            utility_e6: if citations.is_empty() { 600_000 } else { 850_000 },
            capability_e6: 500_000,
        },
    )
    .ok();
    let response = RagResponse {
        answer_digest,
        citations,
        grounded,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-rag".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: answer_digest,
        evidence_refs: refs,
        confidence_bps: None,
        uncertainty_note: note.map(str::to_string),
        execution_id: format!("rag:{}", answer_digest.to_hex()),
        formal_invariant_proof,
    };
    (response, record)
}

/// Records a citation list. A non-empty list is not grounding: call
/// `bind_citations` with chunks that already passed `authorized_retrieval`.
pub fn build_response(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
) -> (RagResponse, WorkerExecutionRecord) {
    let note = if citations.is_empty() {
        "response has no citations"
    } else {
        "citation list is not a grounding proof"
    };
    response_pair(query, answer, citations, false, Some(note))
}

/// Grounding holds only when every citation names an authorized chunk whose
/// content digest and source match. This does not prove the chunk is true.
pub fn bind_citations(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    authorized: &[&RetrievalChunk],
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    for chunk in authorized {
        if chunk.content.len() > 32768
            || Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", &chunk.content) != chunk.expected_digest
        {
            return Err("invalid retrieved chunk");
        }
    }
    let bound = !citations.is_empty()
        && citations.iter().all(|citation| {
            authorized.iter().any(|chunk| {
                chunk.source_ref == citation.source_ref
                    && chunk.expected_digest == citation.chunk_digest
            })
        });
    let note = if citations.is_empty() {
        Some("response has no citations")
    } else if !bound {
        Some("citation is not bound to an authorized chunk")
    } else {
        None
    };
    Ok(response_pair(query, answer, citations, bound, note))
}

/// Builds chunks only from hits that exist in the immutable snapshot, then
/// applies tenant authorization and citation binding. A document that is in
/// the index but absent from `hits` cannot ground the answer.
pub fn ground_retrieved(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    index: &retrieval::Bm25Index,
    hits: &[retrieval::Hit],
    tenant: &str,
    subject: &str,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    let mut chunks = Vec::with_capacity(hits.len());
    for hit in hits {
        if hit.id.is_empty() || hit.id != hit.id.trim() {
            return Err("hit is outside snapshot");
        }
        if !seen.insert(hit.id.clone()) {
            return Err("duplicate retrieval hit");
        }
        let document = index.document(&hit.id).ok_or("hit is outside snapshot")?;
        if document.id != hit.id {
            return Err("hit is outside snapshot");
        }
        chunks.push(RetrievalChunk {
            tenant: tenant.to_string(),
            readers: vec![subject.to_string()],
            content: document.text.as_bytes().to_vec(),
            expected_digest: Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", document.text.as_bytes()),
            source_ref: Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", document.id.as_bytes()),
        });
    }
    let authorized = authorized_retrieval(tenant, subject, &chunks)?;
    bind_citations(query, answer, citations, &authorized)
}

/// Grounds a retrieved hit only when that hit's text is included under the
/// supplied `arkhe-mmr` root. The root is not a checkpoint and is not authenticated.
// Preserved public signature used by retrieval-envelope tests without wrapping in a request struct.
#[allow(clippy::too_many_arguments)]
pub fn ground_included(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    index: &retrieval::Bm25Index,
    hits: &[retrieval::Hit],
    tenant: &str,
    subject: &str,
    leaf_index: usize,
    proof: &arkhe_verify_core::mmr::InclusionProof,
    root: &[u8; 32],
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let (response, record) =
        ground_retrieved(query, answer, citations, index, hits, tenant, subject)?;
    if !response.grounded {
        return Ok((response, record));
    }
    if root == &[0u8; 32] {
        return Err("unauthenticated MMR root");
    }
    let leaf = hits
        .get(leaf_index)
        .and_then(|hit| index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = proof.total_leaves == hits.len() as u64
        && proof.leaf_index == leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(leaf_bytes, proof, root)
            .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        query,
        answer,
        response.citations,
        false,
        Some("citation is not included under the supplied MMR root"),
    ))
}

/// Fundamenta um resultado recuperado apenas quando a raiz `AKG-MMR-v2` fornecida é respaldada
/// por um [`SignedSnapshotCheckpoint`] válido verificado contra `trust` antes de checar a inclusão MMR.
#[allow(clippy::too_many_arguments)]
pub fn ground_included_with_checkpoint(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    index: &retrieval::Bm25Index,
    hits: &[retrieval::Hit],
    tenant: &str,
    subject: &str,
    leaf_index: usize,
    proof: &arkhe_verify_core::mmr::InclusionProof,
    root: &[u8; 32],
    checkpoint: Option<&arkhe_verify_core::snapshot_checkpoint::SignedSnapshotCheckpoint>,
    trust: &arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let checkpoint =
        checkpoint.ok_or("unauthenticated MMR root: missing signed snapshot checkpoint")?;
    checkpoint
        .verify(tenant, root, Some(hits.len()), trust)
        .map_err(|_| "unauthenticated MMR root: invalid signed snapshot checkpoint")?;
    let (response, record) =
        ground_retrieved(query, answer, citations, index, hits, tenant, subject)?;
    if !response.grounded {
        return Ok((response, record));
    }
    let leaf = hits
        .get(leaf_index)
        .and_then(|hit| index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = proof.total_leaves == hits.len() as u64
        && proof.leaf_index == leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(leaf_bytes, proof, root)
            .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        query,
        answer,
        response.citations,
        false,
        Some("citation is not included under the authenticated snapshot MMR root"),
    ))
}
/// A candidate must be authorized before its bytes are used to assemble a prompt.
/// This does not classify malicious natural language; retrieved content remains untrusted.
pub struct RetrievalChunk {
    pub tenant: String,
    pub readers: Vec<String>,
    pub content: Vec<u8>,
    pub expected_digest: Digest32,
    pub source_ref: Digest32,
}
pub fn authorized_retrieval<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    if tenant.trim().is_empty() || subject.trim().is_empty() {
        return Err("identity required");
    }
    let mut result = Vec::new();
    for chunk in chunks {
        if chunk.tenant != tenant || !chunk.readers.iter().any(|s| s == subject) {
            continue;
        }
        if chunk.content.len() > 32768
            || Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", &chunk.content) != chunk.expected_digest
        {
            return Err("invalid retrieved chunk");
        }
        result.push(chunk);
    }
    if result.len() > 32 {
        return Err("retrieval budget exceeded");
    }
    Ok(result)
}
