use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
pub use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust,
};

pub mod citation;
pub mod decoder;
pub mod ncm_harness;
#[cfg(feature = "cross-encoder-onnx")]
pub mod onnx_reranker;
pub mod retrieval;
pub mod vq_tokenv;

pub use retrieval::{
    rag_chaff_rejections_total, shannon_entropy_bits, ChaffGuardError, ChaffGuardReport,
    ChaffRejectionReason, TenantChaffGuard, TenantIngestionPolicy,
    METRIC_RAG_CHAFF_REJECTIONS_TOTAL,
};

/// Requisição tipada para fundamentar um resultado recuperado sob uma raiz `AKG-MMR-v2`.
#[derive(Clone)]
pub struct GroundingRequest<'a> {
    pub query: &'a [u8],
    pub answer: &'a [u8],
    pub citations: Vec<Citation>,
    pub index: &'a retrieval::Bm25Index,
    pub hits: &'a [retrieval::Hit],
    pub tenant: &'a str,
    pub subject: &'a str,
    pub leaf_index: usize,
    pub proof: &'a arkhe_verify_core::mmr::InclusionProof,
    pub root: &'a [u8; 32],
}

/// Requisição tipada para fundamentar um resultado recuperado com verificação de
/// [`SignedSnapshotCheckpoint`] contra [`SnapshotCheckpointTrust`].
#[derive(Clone)]
pub struct CheckpointGroundingRequest<'a> {
    pub grounding: GroundingRequest<'a>,
    pub checkpoint: Option<&'a SignedSnapshotCheckpoint>,
    pub trust: &'a SnapshotCheckpointTrust,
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
pub fn ground_included(
    req: GroundingRequest<'_>,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let (response, record) = ground_retrieved(
        req.query,
        req.answer,
        req.citations,
        req.index,
        req.hits,
        req.tenant,
        req.subject,
    )?;
    if !response.grounded {
        return Ok((response, record));
    }
    if req.root == &[0u8; 32] {
        return Err("unauthenticated MMR root");
    }
    let leaf = req
        .hits
        .get(req.leaf_index)
        .and_then(|hit| req.index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = req.proof.total_leaves == req.hits.len() as u64
        && req.proof.leaf_index == req.leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
            leaf_bytes, req.proof, req.root,
        )
        .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        req.query,
        req.answer,
        response.citations,
        false,
        Some("citation is not included under the supplied MMR root"),
    ))
}

/// Fundamenta um resultado recuperado apenas quando a raiz `AKG-MMR-v2` fornecida é respaldada
/// por um [`SignedSnapshotCheckpoint`] válido verificado contra `trust` antes de checar a inclusão MMR.
pub fn ground_included_with_checkpoint(
    req: CheckpointGroundingRequest<'_>,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let grounding = req.grounding;
    let checkpoint = req
        .checkpoint
        .ok_or("unauthenticated MMR root: missing signed snapshot checkpoint")?;
    checkpoint
        .verify(
            grounding.tenant,
            grounding.root,
            Some(grounding.hits.len()),
            req.trust,
        )
        .map_err(|_| "unauthenticated MMR root: invalid signed snapshot checkpoint")?;
    let (response, record) = ground_retrieved(
        grounding.query,
        grounding.answer,
        grounding.citations,
        grounding.index,
        grounding.hits,
        grounding.tenant,
        grounding.subject,
    )?;
    if !response.grounded {
        return Ok((response, record));
    }
    let leaf = grounding
        .hits
        .get(grounding.leaf_index)
        .and_then(|hit| grounding.index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = grounding.proof.total_leaves == grounding.hits.len() as u64
        && grounding.proof.leaf_index == grounding.leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
            leaf_bytes,
            grounding.proof,
            grounding.root,
        )
        .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        grounding.query,
        grounding.answer,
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
    authorized_retrieval_with_policy(tenant, subject, chunks, &TenantIngestionPolicy::default())
}

/// Recuperação autorizada com guarda determinística anti-chaff, anti-duplicação e cota por tenant.
pub fn authorized_retrieval_with_policy<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
    policy: &TenantIngestionPolicy,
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
    if result.len() > policy.max_chunks_per_window {
        let mut guard = TenantChaffGuard::new(policy.clone()).map_err(|_| "invalid chaff policy")?;
        let texts: Vec<std::borrow::Cow<'_, str>> = result
            .iter()
            .map(|c| String::from_utf8_lossy(&c.content))
            .collect();
        let _ = guard.admit_texts(tenant, texts.iter().map(|s| s.as_ref()));
        return Err("retrieval budget exceeded");
    }
    let mut guard = TenantChaffGuard::new(policy.clone()).map_err(|_| "invalid chaff policy")?;
    let texts: Vec<std::borrow::Cow<'_, str>> = result
        .iter()
        .map(|c| String::from_utf8_lossy(&c.content))
        .collect();
    guard
        .admit_texts(tenant, texts.iter().map(|s| s.as_ref()))
        .map_err(|err| match err.reason {
            ChaffRejectionReason::DuplicateFlood => "duplicate chunk flood rejected",
            ChaffRejectionReason::NearDuplicateFlood => "near-duplicate chunk flood rejected",
            ChaffRejectionReason::LowEntropyChaff => "low-entropy chaff chunk rejected",
            ChaffRejectionReason::LowLexicalDensity => "low-density chaff chunk rejected",
            ChaffRejectionReason::WindowQuotaExceeded => "retrieval budget exceeded",
            ChaffRejectionReason::EmptyTenant => "identity required",
            ChaffRejectionReason::InvalidPolicy => "invalid chaff policy",
        })?;
    Ok(result)
}
