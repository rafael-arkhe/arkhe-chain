//! Portão determinístico de avaliação RAG (`Recall@4`, `MRR`, `NDCG` e `faithfulness_rate`)
//! exercitando o consumidor real `AskPipeline` + `InvariantRetriever` (com `CalibratedScoreReranker`
//! injetado via `with_reranker`) e `CitationVerifier` fail-closed sobre corpus congelado.

use arkhe_ask::pipeline::{
    AskError, AskPipeline, ChunkStore, GeneratedAnswer, LlmProvider, StoredChunk,
};
use arkhe_ask::providers::invariant::InvariantRetriever;
use arkhe_ask::providers::EchoProvider;
use arkhe_rag::ncm_harness::ClaimData;
use arkhe_rag::retrieval::{
    compute_ndcg_at_k, compute_recall_at_k, compute_reciprocal_rank, CalibratedScoreReranker,
    RagEvalReport,
};
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct EvalCorpusFixture {
    tenant_id: String,
    k: usize,
    chunks: Vec<FixtureChunk>,
    cases: Vec<EvalCase>,
}

#[derive(Debug, Deserialize)]
struct FixtureChunk {
    id: String,
    text: String,
}

#[derive(Debug, Deserialize)]
struct EvalCase {
    id: String,
    query: String,
    relevant_ids: Vec<String>,
    dense_ranking: Vec<String>,
    unsupported_claim: String,
}

struct DeterministicDenseStore {
    chunks_by_id: HashMap<String, StoredChunk>,
    rankings_by_query: HashMap<String, Vec<String>>,
}

#[async_trait]
impl ChunkStore for DeterministicDenseStore {
    async fn retrieve(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
    ) -> Result<Vec<StoredChunk>, String> {
        let Some(ids) = self.rankings_by_query.get(query) else {
            return Ok(Vec::new());
        };
        Ok(ids
            .iter()
            .take(k)
            .filter_map(|id| self.chunks_by_id.get(id))
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
            .collect())
    }
}

struct UnsupportedClaimLlm {
    unsupported_claim: String,
}

#[async_trait]
impl LlmProvider for UnsupportedClaimLlm {
    async fn answer(
        &self,
        _query: &str,
        chunks: &[StoredChunk],
    ) -> Result<GeneratedAnswer, String> {
        let cited = chunks.first().ok_or("nenhum chunk recuperado")?;
        Ok(GeneratedAnswer {
            answer: self.unsupported_claim.clone(),
            claims: vec![ClaimData {
                text: self.unsupported_claim.clone(),
                evidence_id: cited.id.clone(),
            }],
        })
    }
}

fn load_fixture() -> EvalCorpusFixture {
    serde_json::from_str(include_str!("fixtures/rag_eval_corpus.json"))
        .expect("fixture rag_eval_corpus.json deve ser JSON válido")
}

fn build_retriever(fixture: &EvalCorpusFixture) -> InvariantRetriever<DeterministicDenseStore> {
    let stored_chunks: Vec<StoredChunk> = fixture
        .chunks
        .iter()
        .map(|c| StoredChunk {
            tenant_id: fixture.tenant_id.clone(),
            id: c.id.clone(),
            text: c.text.clone(),
        })
        .collect();
    let chunks_by_id: HashMap<String, StoredChunk> = stored_chunks
        .iter()
        .cloned()
        .map(|c| (c.id.clone(), c))
        .collect();
    let rankings_by_query: HashMap<String, Vec<String>> = fixture
        .cases
        .iter()
        .map(|case| (case.query.clone(), case.dense_ranking.clone()))
        .collect();

    InvariantRetriever::new(
        DeterministicDenseStore {
            chunks_by_id,
            rankings_by_query,
        },
        stored_chunks,
        1.2,
        0.75,
        60,
        16,
    )
    .expect("snapshot invariante do corpus congelado deve ser válido")
    .with_reranker(Arc::new(CalibratedScoreReranker::default()))
}

#[tokio::test]
async fn rag_eval_meets_recall_mrr_and_faithfulness_thresholds() {
    let fixture = load_fixture();
    assert_eq!(fixture.k, 4, "portão CI exige avaliação em k = 4");
    assert!(
        fixture.cases.len() >= 10,
        "corpus congelado deve conter ao menos 10 casos de avaliação"
    );

    let retriever = build_retriever(&fixture);
    let expected_root = retriever
        .snapshot_root(&fixture.tenant_id)
        .expect("raiz MMR do tenant de avaliação deve existir");

    let mut recall_sum = 0.0;
    let mut mrr_sum = 0.0;
    let mut ndcg_sum = 0.0;
    let mut faithful_decisions = 0usize;
    let mut total_faithfulness_checks = 0usize;

    for case in &fixture.cases {
        // 1. Recuperação híbrida + reranking calibrado + verificação criptográfica MMR.
        let batch = retriever
            .retrieve_evidenced(&fixture.tenant_id, &case.query, fixture.k)
            .await
            .unwrap_or_else(|e| panic!("falha na recuperação do caso {}: {e}", case.id));
        assert_eq!(
            batch.chunks.len(),
            batch.evidence.len(),
            "cada chunk recuperado no caso {} deve trazer prova MMR",
            case.id
        );
        for ev in &batch.evidence {
            assert!(
                ev.verify(&fixture.tenant_id, &expected_root),
                "prova de inclusão MMR inválida para chunk {} no caso {}",
                ev.id,
                case.id
            );
        }

        let retrieved_ids: Vec<String> = batch.chunks.iter().map(|c| c.id.clone()).collect();
        recall_sum += compute_recall_at_k(&retrieved_ids, &case.relevant_ids, fixture.k);
        mrr_sum += compute_reciprocal_rank(&retrieved_ids, &case.relevant_ids, fixture.k);
        ndcg_sum += compute_ndcg_at_k(&retrieved_ids, &case.relevant_ids, fixture.k);

        // 2. Consumidor real AskPipeline (caso suportado): deve aprovar e citar evidência válida.
        let grounded_pipeline = AskPipeline::new(build_retriever(&fixture), EchoProvider);
        let grounded = grounded_pipeline
            .ask(&fixture.tenant_id, &case.query)
            .await
            .unwrap_or_else(|e| panic!("caso suportado {} falhou no AskPipeline: {e:?}", case.id));
        total_faithfulness_checks += 1;
        if !grounded.citation_proof.evidence_ids.is_empty()
            && grounded
                .chunk_evidence
                .iter()
                .all(|ev| ev.verify(&fixture.tenant_id, &expected_root))
        {
            faithful_decisions += 1;
        }

        // 3. Consumidor real AskPipeline (caso adversarial não suportado):
        //    CitationVerifier deve recusar em modo fail-closed (0 alegações não suportadas aceitas).
        let hallucinating_pipeline = AskPipeline::new(
            build_retriever(&fixture),
            UnsupportedClaimLlm {
                unsupported_claim: case.unsupported_claim.clone(),
            },
        );
        let rejected = hallucinating_pipeline
            .ask(&fixture.tenant_id, &case.query)
            .await;
        total_faithfulness_checks += 1;
        match rejected {
            Err(AskError::UnsupportedClaim(_)) => {
                faithful_decisions += 1;
            }
            other => {
                panic!(
                    "caso adversarial {} aceitou alegação não suportada ou retornou erro inesperado: {other:?}",
                    case.id
                );
            }
        }
    }

    let n = fixture.cases.len() as f64;
    let report = RagEvalReport {
        recall_at_k: recall_sum / n,
        mrr: mrr_sum / n,
        ndcg: ndcg_sum / n,
        faithfulness_rate: faithful_decisions as f64 / total_faithfulness_checks as f64,
    };

    assert!(
        report.recall_at_k >= 0.90,
        "recall@4 abaixo do limiar CI (>= 0.90): {report:?}"
    );
    assert!(
        report.mrr >= 0.80,
        "MRR abaixo do limiar CI (>= 0.80): {report:?}"
    );
    assert!(
        report.ndcg >= 0.80,
        "NDCG@4 abaixo do limiar CI (>= 0.80): {report:?}"
    );
    assert_eq!(
        report.faithfulness_rate, 1.0,
        "faithfulness_rate deve ser 1.0 (0 alegações não suportadas aceitas): {report:?}"
    );
    assert!(
        report.meets_thresholds(0.90, 0.80, 1.0),
        "RagEvalReport falhou na verificação agregada de limiares: {report:?}"
    );
}
