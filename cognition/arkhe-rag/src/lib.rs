use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};

pub mod citation;
pub mod decoder;
pub mod ncm_harness;
pub mod retrieval;
pub mod vq_tokenv;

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

const SNAPSHOT_CHECKPOINT_DOMAIN: &[u8] = b"AKG:RAG:SNAPSHOT-CHECKPOINT:v1\0";

/// Trust policy used to authenticate a [`SignedSnapshotCheckpoint`] offline.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SnapshotTrust {
    pub public_key: [u8; 32],
    pub tenant_id: String,
    pub earliest_issued_at: u64,
    pub latest_issued_at: u64,
}

/// Authenticated Ed25519-signed MMR snapshot checkpoint binding a tenant's
/// immutable retrieval corpus root and leaf count.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedSnapshotCheckpoint {
    pub tenant_id: String,
    pub leaf_count: usize,
    pub root: [u8; 32],
    pub issued_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub signature_hex: String,
}

impl SignedSnapshotCheckpoint {
    /// Canonical domain-separated bytes signed by the snapshot issuer.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            SNAPSHOT_CHECKPOINT_DOMAIN.len()
                + 8
                + self.tenant_id.len()
                + 8
                + 32
                + 8
                + 8
                + self.key_id.as_deref().map_or(0, str::len),
        );
        out.extend_from_slice(SNAPSHOT_CHECKPOINT_DOMAIN);
        out.extend_from_slice(&(self.tenant_id.len() as u64).to_be_bytes());
        out.extend_from_slice(self.tenant_id.as_bytes());
        out.extend_from_slice(&(self.leaf_count as u64).to_be_bytes());
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        if let Some(ref kid) = self.key_id {
            out.extend_from_slice(&(kid.len() as u64).to_be_bytes());
            out.extend_from_slice(kid.as_bytes());
        } else {
            out.extend_from_slice(&0u64.to_be_bytes());
        }
        out
    }

    /// Sign a snapshot checkpoint with an Ed25519 signing key.
    pub fn sign(
        tenant_id: impl Into<String>,
        leaf_count: usize,
        root: [u8; 32],
        issued_at: u64,
        key_id: Option<String>,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<Self, &'static str> {
        use ed25519_dalek::Signer as _;
        let tenant_id = tenant_id.into();
        if tenant_id.trim().is_empty() || leaf_count == 0 || root == [0u8; 32] {
            return Err("unauthenticated MMR root");
        }
        let mut checkpoint = Self {
            tenant_id,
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

    /// Verify the snapshot checkpoint signature, non-zero root, tenant scope,
    /// and issuance window against `trust`.
    pub fn verify(&self, trust: &SnapshotTrust) -> Result<(), &'static str> {
        if self.root == [0u8; 32] || self.leaf_count == 0 {
            return Err("unauthenticated MMR root");
        }
        if self.tenant_id.trim().is_empty()
            || trust.tenant_id.trim().is_empty()
            || self.tenant_id != trust.tenant_id
        {
            return Err("snapshot checkpoint tenant mismatch");
        }
        if self.issued_at < trust.earliest_issued_at || self.issued_at > trust.latest_issued_at {
            return Err("snapshot checkpoint outside validity window");
        }
        if trust.public_key == [0u8; 32] {
            return Err("unauthenticated MMR root");
        }
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&trust.public_key)
            .map_err(|_| "invalid snapshot trust key")?;
        if vk.is_weak() {
            return Err("weak snapshot trust key");
        }
        let raw_sig = hex::decode(&self.signature_hex)
            .map_err(|_| "invalid snapshot checkpoint signature")?;
        let sig = ed25519_dalek::Signature::from_slice(&raw_sig)
            .map_err(|_| "invalid snapshot checkpoint signature")?;
        vk.verify_strict(&self.signing_bytes(), &sig)
            .map_err(|_| "unauthenticated MMR root")
    }
}

/// Grounds a retrieved hit only when that hit's text is included under an
/// authenticated [`SignedSnapshotCheckpoint`] verified against `trust`.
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
    proof: &[arkhe_verify_core::mmr::ProofStep],
    checkpoint: &SignedSnapshotCheckpoint,
    trust: &SnapshotTrust,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let (response, record) =
        ground_retrieved(query, answer, citations, index, hits, tenant, subject)?;
    if !response.grounded {
        return Ok((response, record));
    }
    checkpoint.verify(trust)?;
    if checkpoint.tenant_id != tenant {
        return Err("snapshot checkpoint tenant mismatch");
    }
    if checkpoint.leaf_count != hits.len() {
        return Err("snapshot checkpoint leaf count mismatch");
    }
    let leaf = hits
        .get(leaf_index)
        .and_then(|hit| index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = arkhe_verify_core::mmr::verify_proof_at(
        leaf_bytes,
        checkpoint.leaf_count,
        leaf_index,
        proof,
        &checkpoint.root,
    )
    .map_err(|_| "invalid MMR proof")?;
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
        Some("citation is not included under the authenticated snapshot checkpoint"),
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
