//! Avaliador nightly de RAG com reranker cross-encoder ONNX (`ort`) pinado por SHA-256.
//!
//! Uso:
//! - Exportar o artefato ONNX canônico e imprimir seu SHA-256:
//!   `cargo run -p arkhe-rag --features cross-encoder-onnx --example nightly_rag_eval -- --export-canonical-onnx /tmp/model.onnx`
//! - Executar a avaliação completa com modelo pinado por SHA-256:
//!   `cargo run -p arkhe-rag --features cross-encoder-onnx --example nightly_rag_eval -- --model /tmp/model.onnx --sha256 <hex> --output /tmp/report.json`

use arkhe_rag::onnx_reranker::build_canonical_cross_encoder_onnx_bytes;
use arkhe_rag::retrieval::{default_reranker, Bm25Index, Document, Hit, PinnedRerankerModel};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
struct QueryEvalResult {
    query: String,
    expected_doc: String,
    top1_before: String,
    top1_after: String,
    rank_before: usize,
    rank_after: usize,
    top1_onnx_score_milli: i64,
    passed: bool,
}

#[derive(Debug, Serialize)]
struct NightlyRagEvalReport {
    schema_version: &'static str,
    reranker: &'static str,
    model_sha256: String,
    total_queries: usize,
    recall_at_1_before_bps: u32,
    recall_at_1_after_bps: u32,
    mrr_before_bps: u32,
    mrr_after_bps: u32,
    ndcg_before_bps: u32,
    ndcg_after_bps: u32,
    min_recall_at_1_bps: u32,
    min_mrr_bps: u32,
    verdict: &'static str,
    queries: Vec<QueryEvalResult>,
}

fn golden_corpus() -> Vec<Document> {
    [
        (
            "pay-approval",
            "Transferências de pagamento de alto valor exigem aprovação humana explícita e recibo assinado.",
        ),
        (
            "lgpd-export",
            "Exportação de dados pessoais exige consentimento explícito registrado conforme a LGPD.",
        ),
        (
            "audit-logs",
            "Logs de auditoria devem preservar evidência criptográfica imutável no WormGraph MMR.",
        ),
        (
            "containment-gate",
            "O ContainmentGate bloqueia ações irreversíveis em modo fail-closed quando o orçamento falha.",
        ),
        (
            "onnx-pinning",
            "Artefatos ONNX de reranking devem ser verificados por digest SHA-256 antes da carga no ort.",
        ),
        (
            "citation-check",
            "Citações sem evidência textual compatível são recusadas com erro de suporte insuficiente.",
        ),
    ]
    .into_iter()
    .map(|(id, text)| Document {
        id: id.into(),
        text: text.into(),
    })
    .collect()
}

fn golden_judgments() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "pagamento aprovação humana recibo",
            "audit-logs",
            "pay-approval",
        ),
        (
            "exportação consentimento explícito LGPD",
            "pay-approval",
            "lgpd-export",
        ),
        (
            "logs auditoria evidência WormGraph MMR",
            "lgpd-export",
            "audit-logs",
        ),
        (
            "ContainmentGate fail-closed ações irreversíveis",
            "citation-check",
            "containment-gate",
        ),
        (
            "artefatos ONNX digest SHA-256 ort",
            "containment-gate",
            "onnx-pinning",
        ),
        (
            "citações evidência textual suporte insuficiente",
            "onnx-pinning",
            "citation-check",
        ),
    ]
}

fn to_bps(ratio: f64) -> u32 {
    (ratio.clamp(0.0, 1.0) * 10_000.0).round() as u32
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let mut export_path: Option<PathBuf> = None;
    let mut model_path: Option<PathBuf> = None;
    let mut expected_sha256: Option<String> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut min_recall_at_1_bps: u32 = 9_000;
    let mut min_mrr_bps: u32 = 9_000;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--export-canonical-onnx" => {
                i += 1;
                export_path = args.get(i).map(PathBuf::from);
            }
            "--model" => {
                i += 1;
                model_path = args.get(i).map(PathBuf::from);
            }
            "--sha256" => {
                i += 1;
                expected_sha256 = args.get(i).cloned();
            }
            "--output" => {
                i += 1;
                output_path = args.get(i).map(PathBuf::from);
            }
            "--min-recall-at-1-bps" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    min_recall_at_1_bps = val.parse()?;
                }
            }
            "--min-mrr-bps" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    min_mrr_bps = val.parse()?;
                }
            }
            other => {
                return Err(format!("argumento desconhecido: {other}").into());
            }
        }
        i += 1;
    }

    if let Some(path) = export_path {
        let bytes = build_canonical_cross_encoder_onnx_bytes();
        let digest = arkhe_rag::citation::sha256_hex(&bytes);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(&path, &bytes)?;
        println!("{digest}");
        return Ok(());
    }

    let model_path = model_path.ok_or("parâmetro obrigatório ausente: --model <caminho.onnx>")?;
    let expected_sha256 =
        expected_sha256.ok_or("parâmetro obrigatório ausente: --sha256 <64-hex>")?;

    let pin = PinnedRerankerModel::new(model_path, expected_sha256)?;
    let reranker = default_reranker(Some(&pin))?;
    let verified_sha256 = reranker
        .model_sha256()
        .ok_or("reranker ativo não reportou digest SHA-256 pinado")?
        .to_string();

    let index = Bm25Index::new(golden_corpus(), 1.2, 0.75)?;
    let rt = tokio::runtime::Builder::new_current_thread().build()?;
    let judgments = golden_judgments();
    let n = judgments.len() as f64;

    let mut recall_before = 0usize;
    let mut recall_after = 0usize;
    let mut mrr_before = 0.0f64;
    let mut mrr_after = 0.0f64;
    let mut ndcg_before = 0.0f64;
    let mut ndcg_after = 0.0f64;
    let mut query_results = Vec::with_capacity(judgments.len());

    for (query, distractor, relevant) in judgments {
        let initial_hits = vec![
            Hit {
                id: distractor.into(),
                score: 0.02,
            },
            Hit {
                id: relevant.into(),
                score: 0.01,
            },
        ];
        let ranked = rt.block_on(reranker.rerank_async(query, initial_hits.clone(), &index))?;
        let rank_before = initial_hits
            .iter()
            .position(|h| h.id == relevant)
            .ok_or("documento relevante ausente antes do reranking")?
            + 1;
        let rank_after = ranked
            .iter()
            .position(|h| h.id == relevant)
            .ok_or("documento relevante ausente após o reranking")?
            + 1;

        if rank_before == 1 {
            recall_before += 1;
        }
        if rank_after == 1 {
            recall_after += 1;
        }
        mrr_before += 1.0 / rank_before as f64;
        mrr_after += 1.0 / rank_after as f64;
        ndcg_before += 1.0 / ((rank_before + 1) as f64).log2();
        ndcg_after += 1.0 / ((rank_after + 1) as f64).log2();

        query_results.push(QueryEvalResult {
            query: query.into(),
            expected_doc: relevant.into(),
            top1_before: initial_hits[0].id.clone(),
            top1_after: ranked[0].id.clone(),
            rank_before,
            rank_after,
            top1_onnx_score_milli: (ranked[0].score * 1000.0).round() as i64,
            passed: rank_after == 1,
        });
    }

    let recall_at_1_before_bps = to_bps(recall_before as f64 / n);
    let recall_at_1_after_bps = to_bps(recall_after as f64 / n);
    let mrr_before_bps = to_bps(mrr_before / n);
    let mrr_after_bps = to_bps(mrr_after / n);
    let ndcg_before_bps = to_bps(ndcg_before / n);
    let ndcg_after_bps = to_bps(ndcg_after / n);

    let passed = recall_at_1_after_bps >= min_recall_at_1_bps
        && mrr_after_bps >= min_mrr_bps
        && ndcg_after_bps > ndcg_before_bps;

    let report = NightlyRagEvalReport {
        schema_version: "arkhe.rag.nightly_eval.v1",
        reranker: "OnnxCrossEncoderReranker",
        model_sha256: verified_sha256,
        total_queries: query_results.len(),
        recall_at_1_before_bps,
        recall_at_1_after_bps,
        mrr_before_bps,
        mrr_after_bps,
        ndcg_before_bps,
        ndcg_after_bps,
        min_recall_at_1_bps,
        min_mrr_bps,
        verdict: if passed { "PASS" } else { "FAIL_CLOSED" },
        queries: query_results,
    };

    let json = serde_json::to_string_pretty(&report)?;
    if let Some(path) = output_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(&path, format!("{json}\n"))?;
    }
    println!("{json}");

    if !passed {
        return Err(format!(
            "FAIL_CLOSED: recall@1={}bps (min={}bps), mrr={}bps (min={}bps)",
            recall_at_1_after_bps, min_recall_at_1_bps, mrr_after_bps, min_mrr_bps
        )
        .into());
    }
    Ok(())
}
