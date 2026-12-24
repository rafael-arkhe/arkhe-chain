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
    compute_conformal_coverage_under_shift, compute_ece, compute_ndcg_at_k, compute_recall_at_k,
    compute_reciprocal_rank, derive_rag_epistemic_state, sha256_jcs_canonical, Bm25Index,
    CalibratedScoreReranker, Document, HybridRetriever, RagEpistemicState, RagEvalReport, Reranker,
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
        ece: 0.0,
        conformal_coverage_under_shift: 1.0,
        derived_epistemic_state: RagEpistemicState::EmpiricallyValidated,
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

#[tokio::test]
async fn rag_eval_meets_recall_mrr_faithfulness_ece_and_conformal_shift_thresholds() {
    let fixture = load_fixture();
    let docs: Vec<Document> = fixture
        .chunks
        .iter()
        .map(|c| Document::new(c.id.clone(), c.text.clone()))
        .collect();
    let index = Bm25Index::new(docs, 1.2, 0.75).expect("índice BM25 do corpus congelado válido");
    let hybrid = HybridRetriever::new(index, 60, 16).expect("HybridRetriever válido");
    let reranker = CalibratedScoreReranker::default();

    let mut recall_sum = 0.0;
    let mut mrr_sum = 0.0;
    let mut ndcg_sum = 0.0;
    let mut faithful_decisions = 0usize;
    let mut total_faithfulness_checks = 0usize;
    let mut scored_labels: Vec<(f64, bool)> = Vec::new();
    let mut calibration_scores: Vec<f64> = Vec::new();
    let mut shifted_scores: Vec<f64> = Vec::new();

    for (idx, case) in fixture.cases.iter().enumerate() {
        let fused = hybrid
            .retrieve(&case.query, Ok(case.dense_ranking.clone()))
            .unwrap_or_else(|e| panic!("falha RRF no caso {}: {e}", case.id));
        let reranked = reranker
            .rerank(&case.query, fused, &hybrid.lexical)
            .unwrap_or_else(|e| panic!("falha CalibratedScoreReranker no caso {}: {e}", case.id));

        let retrieved_ids: Vec<String> = reranked
            .iter()
            .take(fixture.k)
            .map(|h| h.id.clone())
            .collect();
        recall_sum += compute_recall_at_k(&retrieved_ids, &case.relevant_ids, fixture.k);
        mrr_sum += compute_reciprocal_rank(&retrieved_ids, &case.relevant_ids, fixture.k);
        ndcg_sum += compute_ndcg_at_k(&retrieved_ids, &case.relevant_ids, fixture.k);

        for hit in reranked.iter().take(fixture.k) {
            let is_relevant = case.relevant_ids.iter().any(|rel| rel == &hit.id);
            scored_labels.push((hit.score, is_relevant));
        }

        // Partição estratificada determinística: índices pares para calibração,
        // índices ímpares sob shift de distribuição no recuperador denso (fallback lexical).
        if idx % 2 == 0 {
            let cal_score = reranked
                .iter()
                .find(|h| case.relevant_ids.iter().any(|rel| rel == &h.id))
                .map(|h| h.score)
                .unwrap_or(0.0);
            calibration_scores.push(cal_score);
        } else {
            // Simula shift de distribuição no recuperador denso (degradação para fallback lexical).
            let shifted_fused = hybrid
                .retrieve(&case.query, Err("dense_distribution_shift".into()))
                .unwrap_or_else(|e| panic!("falha RRF sob shift no caso {}: {e}", case.id));
            let shifted_reranked = reranker
                .rerank(&case.query, shifted_fused, &hybrid.lexical)
                .unwrap_or_else(|e| panic!("falha reranker sob shift no caso {}: {e}", case.id));
            let shift_score = shifted_reranked
                .iter()
                .find(|h| case.relevant_ids.iter().any(|rel| rel == &h.id))
                .map(|h| h.score)
                .unwrap_or(0.0);
            shifted_scores.push(shift_score);
        }

        // Consumidor real AskPipeline: suportado + adversarial não suportado.
        let grounded_pipeline = AskPipeline::new(build_retriever(&fixture), EchoProvider);
        let grounded = grounded_pipeline
            .ask(&fixture.tenant_id, &case.query)
            .await
            .unwrap_or_else(|e| panic!("caso suportado {} falhou no AskPipeline: {e:?}", case.id));
        total_faithfulness_checks += 1;
        if !grounded.citation_proof.evidence_ids.is_empty() {
            faithful_decisions += 1;
        }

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
        if matches!(rejected, Err(AskError::UnsupportedClaim(_))) {
            faithful_decisions += 1;
        }
    }

    let n = fixture.cases.len() as f64;
    let recall_at_k = recall_sum / n;
    let mrr = mrr_sum / n;
    let ndcg = ndcg_sum / n;
    let faithfulness_rate = faithful_decisions as f64 / total_faithfulness_checks as f64;

    let ece = compute_ece(&scored_labels, 5)
        .expect("compute_ece determinístico deve produzir ECE finito sobre scores calibrados");
    let conformal_coverage_under_shift =
        compute_conformal_coverage_under_shift(&calibration_scores, &shifted_scores, 0.20)
            .expect("compute_conformal_coverage_under_shift deve produzir cobertura finita");

    let min_recall = 0.90;
    let min_mrr = 0.80;
    let min_faithfulness = 1.0;
    let max_ece = 0.25;
    let min_conformal_coverage = 0.80;

    let derived_epistemic_state = derive_rag_epistemic_state(
        recall_at_k,
        mrr,
        ndcg,
        faithfulness_rate,
        ece,
        conformal_coverage_under_shift,
        min_recall,
        min_mrr,
        min_faithfulness,
        max_ece,
        min_conformal_coverage,
    );

    let report = RagEvalReport {
        recall_at_k,
        mrr,
        ndcg,
        faithfulness_rate,
        ece,
        conformal_coverage_under_shift,
        derived_epistemic_state,
    };

    assert_eq!(
        report.derived_epistemic_state,
        RagEpistemicState::CalibratedUnderShift,
        "estado epistêmico deve derivar CALIBRATED_UNDER_SHIFT quando ECE e cobertura sob shift passam: {report:?}"
    );
    assert!(
        report.meets_calibration_thresholds(
            min_recall,
            min_mrr,
            min_faithfulness,
            max_ece,
            min_conformal_coverage,
        ),
        "RagEvalReport falhou em meets_calibration_thresholds: {report:?}"
    );

    // Negativo fail-closed 1: shift severo derruba cobertura conformal e rebaixa estado epistêmico.
    let severe_shift_scores = vec![0.05; calibration_scores.len()];
    let collapsed_coverage =
        compute_conformal_coverage_under_shift(&calibration_scores, &severe_shift_scores, 0.20)
            .expect("cobertura sob shift severo deve ser computável");
    assert!(
        collapsed_coverage < min_conformal_coverage,
        "shift severo deve derrubar cobertura conformal: {collapsed_coverage}"
    );
    let degraded_state = derive_rag_epistemic_state(
        recall_at_k,
        mrr,
        ndcg,
        faithfulness_rate,
        ece,
        collapsed_coverage,
        min_recall,
        min_mrr,
        min_faithfulness,
        max_ece,
        min_conformal_coverage,
    );
    assert_eq!(
        degraded_state,
        RagEpistemicState::EmpiricallyValidated,
        "erosão de cobertura sob shift deve impedir CALIBRATED_UNDER_SHIFT"
    );

    // Negativo fail-closed 2: forjar CALIBRATED_UNDER_SHIFT com ECE acima do limiar ou NaN falha.
    let forged_report = RagEvalReport {
        ece: 0.60,
        conformal_coverage_under_shift: collapsed_coverage,
        derived_epistemic_state: RagEpistemicState::CalibratedUnderShift,
        ..report.clone()
    };
    assert!(
        !forged_report.meets_calibration_thresholds(
            min_recall,
            min_mrr,
            min_faithfulness,
            max_ece,
            min_conformal_coverage,
        ),
        "rótulo epistêmico forjado com ECE/cobertura degradados deve ser rejeitado fail-closed"
    );
    let nan_report = RagEvalReport {
        ece: f64::NAN,
        ..report
    };
    assert!(
        !nan_report.meets_calibration_thresholds(
            min_recall,
            min_mrr,
            min_faithfulness,
            max_ece,
            min_conformal_coverage,
        ),
        "métrica NaN deve falhar fechado em meets_calibration_thresholds"
    );
}

#[test]
fn rag_eval_report_rejects_unknown_fields_and_emits_nfc_jcs_digest() {
    // 1. Fail-closed: chave desconhecida/placeholder em RagEvalReport deve ser rejeitada.
    let unknown_key_json = r#"{
        "recall_at_k": 0.95,
        "mrr": 0.90,
        "ndcg": 0.92,
        "faithfulness_rate": 1.0,
        "ece": 0.04,
        "conformal_coverage_under_shift": 0.91,
        "derived_epistemic_state": "CALIBRATED_UNDER_SHIFT",
        "placeholder_extra_field": "forged"
    }"#;
    let err = serde_json::from_str::<RagEvalReport>(unknown_key_json)
        .expect_err("RagEvalReport deve rejeitar chave desconhecida fail-closed");
    assert!(
        err.to_string().contains("unknown field"),
        "erro de desserialização deve indicar unknown field: {err}"
    );

    // 2. Digest canônico JCS determinístico independente da ordem das chaves no JSON de entrada.
    let json_order_a = r#"{
        "recall_at_k": 0.95,
        "mrr": 0.9,
        "ndcg": 0.92,
        "faithfulness_rate": 1.0,
        "ece": 0.04,
        "conformal_coverage_under_shift": 0.91,
        "derived_epistemic_state": "CALIBRATED_UNDER_SHIFT"
    }"#;
    let json_order_b = r#"{
        "derived_epistemic_state": "CALIBRATED_UNDER_SHIFT",
        "conformal_coverage_under_shift": 0.91,
        "ece": 0.04,
        "faithfulness_rate": 1.0,
        "ndcg": 0.92,
        "mrr": 0.90,
        "recall_at_k": 0.95
    }"#;
    let report_a: RagEvalReport =
        serde_json::from_str(json_order_a).expect("RagEvalReport válido (ordem A)");
    let report_b: RagEvalReport =
        serde_json::from_str(json_order_b).expect("RagEvalReport válido (ordem B)");

    let digest_a = report_a
        .canonical_jcs_digest()
        .expect("canonical_jcs_digest deve gerar SHA-256 canônico");
    let digest_b = report_b
        .canonical_jcs_digest()
        .expect("canonical_jcs_digest deve gerar SHA-256 canônico");
    assert_eq!(digest_a.len(), 64, "digest SHA-256 deve ter 64 hex chars");
    assert_eq!(
        digest_a, digest_b,
        "canonical_jcs_digest deve ser idêntico independente da ordem das chaves"
    );

    // 3. Rejeição fail-closed de NaN e Infinity em canonical_jcs_digest().
    for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let bad_report = RagEvalReport {
            ece: non_finite,
            ..report_a.clone()
        };
        assert!(
            bad_report.canonical_jcs_digest().is_err(),
            "canonical_jcs_digest deve rejeitar métrica não finita ({non_finite})"
        );
    }

    // 4. Disciplina UTF-8 -> NFC -> JCS: strings NFD e NFC produzem SHA-256 idêntico.
    let nfc_label = "avalia\u{00e7}\u{00e3}o-caf\u{00e9}";
    let nfd_label = "avaliac\u{0327}a\u{0303}o-cafe\u{0301}";
    assert_ne!(nfc_label, nfd_label);

    let report_value = serde_json::to_value(&report_a).expect("serialização de RagEvalReport");
    let val_nfc = serde_json::json!({
        "relat\u{00f3}rio": report_value,
        "r\u{00f3}tulo": nfc_label,
    });
    let val_nfd = serde_json::json!({
        "r\u{006f}\u{0301}tulo": nfd_label,
        "relato\u{0301}rio": serde_json::to_value(&report_b).expect("serialização de RagEvalReport"),
    });
    let sha_nfc = sha256_jcs_canonical(&val_nfc).expect("sha256_jcs_canonical NFC");
    let sha_nfd = sha256_jcs_canonical(&val_nfd).expect("sha256_jcs_canonical NFD");
    assert_eq!(sha_nfc.len(), 64);
    assert_eq!(
        sha_nfc, sha_nfd,
        "UTF-8 -> NFC -> JCS deve produzir SHA-256 idêntico para strings NFD e NFC"
    );
}
