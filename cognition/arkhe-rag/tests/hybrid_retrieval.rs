use arkhe_rag::retrieval::{reciprocal_rank_fusion, HybridRetriever};
use arkhe_rag::retrieval::{tokenize, Bm25Index, Document};
use arkhe_rag::retrieval::{Hit, OverlapReranker, Reranker};

#[test]
fn overlap_improves_synthetic_mrr_and_ndcg_when_dense_ranks_wrong_pair_first() {
    let index = Bm25Index::new(corpus(), 1.2, 0.75).unwrap();
    let pairs = [
        ("pagamento aprovação", "logs", "pay"),
        ("consentimento exportação", "pay", "export"),
        ("logs evidência", "export", "logs"),
    ];
    let mut before = 0.0;
    let mut after = 0.0;
    let mut ndcg_before = 0.0;
    let mut ndcg_after = 0.0;
    for (query, wrong, relevant) in pairs {
        let hits = vec![
            Hit {
                id: wrong.into(),
                score: 0.02,
            },
            Hit {
                id: relevant.into(),
                score: 0.01,
            },
        ];
        let ranked = OverlapReranker.rerank(query, hits.clone(), &index).unwrap();
        let rank_before = hits.iter().position(|h| h.id == relevant).unwrap() + 1;
        let rank_after = ranked.iter().position(|h| h.id == relevant).unwrap() + 1;
        before += 1.0 / rank_before as f64;
        after += 1.0 / rank_after as f64;
        ndcg_before += 1.0 / ((rank_before + 1) as f64).log2();
        ndcg_after += 1.0 / ((rank_after + 1) as f64).log2();
    }
    assert_eq!(before / 3.0, 0.5);
    assert_eq!(after / 3.0, 1.0);
    assert!(ndcg_after > ndcg_before);
    let hits = vec![
        Hit {
            id: "logs".into(),
            score: 0.01,
        },
        Hit {
            id: "pay".into(),
            score: 0.01,
        },
    ];
    assert_eq!(
        OverlapReranker
            .rerank("unmatched", hits.clone(), &index)
            .unwrap(),
        hits
    );
    assert!(OverlapReranker
        .rerank(
            "x",
            vec![Hit {
                id: "unknown".into(),
                score: 0.0
            }],
            &index
        )
        .is_err());
}

fn ids(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).into()).collect()
}

#[test]
fn rrf_preserves_surviving_ranker_order_and_rejects_total_failure() {
    for constant in [0, 60] {
        for (a, b) in [
            (Ok(ids(&["z", "a", "b"])), Err("offline".into())),
            (Err("offline".into()), Ok(ids(&["z", "a", "b"]))),
        ] {
            let hits = reciprocal_rank_fusion(a, b, constant, 3).unwrap();
            assert_eq!(
                hits.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(),
                ["z", "a", "b"]
            );
        }
    }
    assert!(reciprocal_rank_fusion(Err("a".into()), Err("b".into()), 60, 3).is_err());
    let hits =
        reciprocal_rank_fusion(Ok(ids(&["a", "a", "b"])), Ok(ids(&["b", "c"])), 60, 3).unwrap();
    assert_eq!(hits[0].id, "b");
    assert!((hits[0].score - (1.0 / 62.0 + 1.0 / 61.0)).abs() < 1e-12);
}

#[test]
fn hybrid_recovers_lexical_hit_and_rejects_unknown_dense_ids() {
    let hybrid =
        HybridRetriever::new(Bm25Index::new(corpus(), 1.2, 0.75).unwrap(), 60, 10).unwrap();
    let hits = hybrid
        .retrieve("pagamento", Ok(ids(&["logs", "pay"])))
        .unwrap();
    assert_eq!(hits[0].id, "pay");
    assert_eq!(
        hybrid
            .retrieve("pagamento", Err("dense offline".into()))
            .unwrap()[0]
            .id,
        "pay"
    );
    assert!(hybrid.retrieve("pagamento", Ok(ids(&["unknown"]))).is_err());
}

fn corpus() -> Vec<Document> {
    [
        ("pay", "pagamento exige aprovação humana"),
        ("export", "exportação exige consentimento explícito"),
        ("logs", "logs devem preservar evidência"),
        ("empty", ""),
    ]
    .into_iter()
    .map(|(id, text)| Document::new(id, text))
    .collect()
}

#[test]
fn bm25_synthetic_recall_at_one_and_tokenization() {
    let index = Bm25Index::new(corpus(), 1.2, 0.75).unwrap();
    let judgments = [
        ("Quem aprova PAGAMENTO?", "pay"),
        ("consentimento para exportação", "export"),
        ("preservar logs", "logs"),
    ];
    let recalled = judgments
        .iter()
        .filter(|(q, relevant)| index.search(q, 1)[0].id == *relevant)
        .count();
    assert_eq!(recalled as f64 / judgments.len() as f64, 1.0);
    assert_eq!(
        tokenize("APROVAÇÃO, humana_42!"),
        ["aprovação", "humana", "42"]
    );
    assert!(index.search("desconhecido", 4).is_empty());
    assert!(index.search("", 4).is_empty());
    assert!(index.search("pagamento", 0).is_empty());
}

#[test]
fn bm25_formula_parameters_and_stable_identity() {
    let docs = vec![Document::new("b", "x x"), Document::new("a", "x")];
    let index = Bm25Index::new(docs.clone(), 1.2, 0.0).unwrap();
    for extreme in [f64::MAX, f64::MIN_POSITIVE, f64::from_bits(1)] {
        assert!(Bm25Index::new(docs.clone(), extreme, 0.75)
            .unwrap()
            .search("x", 4)
            .iter()
            .all(|h| h.score.is_finite() && h.score > 0.0));
    }
    let hits = index.search("x x", 4);
    let expected = (1.0_f64 + 0.5 / 2.5).ln() * 2.0 * 2.2 / 3.2;
    assert!((hits[0].score - expected).abs() < 1e-12);
    let mut reverse = docs.clone();
    reverse.reverse();
    assert_eq!(
        hits,
        Bm25Index::new(reverse, 1.2, 0.0).unwrap().search("x", 4)
    );
    for (k1, b) in [
        (0.0, 0.5),
        (f64::NAN, 0.5),
        (1.0, f64::INFINITY),
        (1.0, -0.1),
    ] {
        assert!(Bm25Index::new(docs.clone(), k1, b).is_err());
    }
    assert!(Bm25Index::new(vec![docs[0].clone(), docs[0].clone()], 1.2, 0.75).is_err());
    let mut padded = docs[0].clone();
    padded.id = " b".into();
    assert!(matches!(
        Bm25Index::new(vec![padded], 1.2, 0.75),
        Err(message) if message == "empty, padded, or duplicate document ID"
    ));
    assert!(Bm25Index::new(vec![], 1.2, 0.75)
        .unwrap()
        .search("x", 1)
        .is_empty());
}

#[test]
fn calibrated_reranker_beats_raw_rrf_on_adversarial_distractors() {
    use arkhe_rag::retrieval::{
        compute_ndcg_at_k, compute_recall_at_k, compute_reciprocal_rank, CalibratedScoreReranker,
        RagEpistemicState, RagEvalReport,
    };

    // Corpus onde termos genéricos ("política", "sistema", "dados", "execução") aparecem em
    // vários documentos, enquanto os documentos verdadeiramente relevantes contêm termos
    // discriminativos raros e bigramas exatos da consulta.
    let docs = vec![
        Document::new(
            "rel-pay",
            "Política de pagamentos Pix exige aprovação humana obrigatória acima do limiar operacional.",
        ),
        Document::new(
            "dist-pay",
            "Política do sistema de dados e execução registra pagamentos pagamentos pagamentos internos sem contexto financeiro detalhado nem trilha de auditoria externa ou revisão operacional complementar.",
        ),
        Document::new(
            "rel-pqc",
            "Recibos AFiR utilizam assinatura pós-quântica ML-DSA-65 conforme FIPS 204.",
        ),
        Document::new(
            "dist-pqc",
            "Política do sistema de dados e execução descreve recibos recibos recibos genéricos de logs e filas distribuídas sem mencionar primitivas criptográficas padronizadas.",
        ),
        Document::new(
            "rel-lgpd",
            "Exportação de dados pessoais sob LGPD exige consentimento explícito e revogável.",
        ),
        Document::new(
            "dist-lgpd",
            "Política do sistema de dados e execução trata exportação exportação exportação de métricas operacionais internas de telemetria sem escopo regulatório.",
        ),
        Document::new(
            "rel-mmr",
            "Inclusão de chunks verificáveis é ancorada em raiz MMR autenticada por checkpoint assinado.",
        ),
        Document::new(
            "dist-mmr",
            "Política do sistema de dados e execução mantém chunks chunks chunks temporários em cache volátil de desenvolvimento local sem compromisso criptográfico.",
        ),
        Document::new(
            "bg-1",
            "Política do sistema de dados e execução define janelas de manutenção semanal.",
        ),
        Document::new(
            "bg-2",
            "Política do sistema de dados e execução padroniza formatos de telemetria.",
        ),
    ];

    let index = Bm25Index::new(docs, 1.2, 0.75).unwrap();
    let hybrid = HybridRetriever::new(index, 60, 10).unwrap();
    let reranker = CalibratedScoreReranker::default();

    // Em cada consulta, o ranker denso simula falha adversarial colocando o distrator em #1
    // e o documento relevante apenas em #4, fazendo o RRF bruto ranquear o distrator no topo.
    let cases = [
        (
            "política pagamentos pix aprovação humana",
            "rel-pay",
            vec!["dist-pay", "bg-1", "bg-2", "rel-pay"],
        ),
        (
            "recibos afir assinatura pós-quântica ml-dsa-65",
            "rel-pqc",
            vec!["dist-pqc", "bg-1", "bg-2", "rel-pqc"],
        ),
        (
            "exportação dados lgpd consentimento explícito",
            "rel-lgpd",
            vec!["dist-lgpd", "bg-1", "bg-2", "rel-lgpd"],
        ),
        (
            "chunks raiz mmr checkpoint assinado",
            "rel-mmr",
            vec!["dist-mmr", "bg-1", "bg-2", "rel-mmr"],
        ),
    ];

    let mut raw_rrf_mrr = 0.0;
    let mut calibrated_mrr = 0.0;
    let mut calibrated_ndcg = 0.0;
    let mut calibrated_recall = 0.0;

    for (query, relevant, dense_order) in &cases {
        let fused = hybrid.retrieve(query, Ok(ids(dense_order))).unwrap();
        let raw_ids: Vec<String> = fused.iter().map(|h| h.id.clone()).collect();
        let reranked = reranker.rerank(query, fused, &hybrid.lexical).unwrap();
        let reranked_ids: Vec<String> = reranked.iter().map(|h| h.id.clone()).collect();

        // Scores calibrados devem permanecer finitos dentro de [0.0, 1.0].
        assert!(reranked
            .iter()
            .all(|h| h.score.is_finite() && (0.0..=1.0).contains(&h.score)));

        let rel = vec![relevant.to_string()];
        raw_rrf_mrr += compute_reciprocal_rank(&raw_ids, &rel, 4);
        calibrated_mrr += compute_reciprocal_rank(&reranked_ids, &rel, 4);
        calibrated_ndcg += compute_ndcg_at_k(&reranked_ids, &rel, 4);
        calibrated_recall += compute_recall_at_k(&reranked_ids, &rel, 4);

        assert_eq!(
            reranked_ids[0], *relevant,
            "CalibratedScoreReranker deve promover {relevant} ao topo para '{query}', obtido {reranked_ids:?}"
        );
    }

    let n = cases.len() as f64;
    let raw_rrf_mrr = raw_rrf_mrr / n;
    let report = RagEvalReport {
        recall_at_k: calibrated_recall / n,
        mrr: calibrated_mrr / n,
        ndcg: calibrated_ndcg / n,
        faithfulness_rate: 1.0,
        ece: 0.0,
        conformal_coverage_under_shift: 1.0,
        derived_epistemic_state: RagEpistemicState::EmpiricallyValidated,
    };

    assert!(
        report.mrr > raw_rrf_mrr,
        "CalibratedScoreReranker (MRR={}) deve superar RRF bruto (MRR={raw_rrf_mrr}) sobre distratores adversariais",
        report.mrr
    );
    assert!(report.meets_thresholds(0.90, 0.80, 1.0));
}

#[test]
fn cross_encoder_http_reranker_local_http_fail_closed_and_fallback() {
    use arkhe_rag::retrieval::{
        CrossEncoderHttpReranker, CrossEncoderResponse, CrossEncoderScoredDoc,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    let index = Bm25Index::new(corpus(), 1.2, 0.75).unwrap();
    let hits = vec![
        Hit {
            id: "logs".into(),
            score: 0.02,
        },
        Hit {
            id: "pay".into(),
            score: 0.01,
        },
    ];

    // 1. Sucesso HTTP 200 em servidor loopback local (zero chamadas externas).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let payload = serde_json::to_string(&CrossEncoderResponse {
            results: vec![
                CrossEncoderScoredDoc {
                    id: "pay".into(),
                    score: 0.97,
                },
                CrossEncoderScoredDoc {
                    id: "logs".into(),
                    score: 0.12,
                },
            ],
        })
        .unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let http_reranker =
        CrossEncoderHttpReranker::new(format!("http://{addr}/rerank"), Duration::from_secs(2))
            .unwrap();
    let ranked = http_reranker
        .rerank("pagamento aprovação", hits.clone(), &index)
        .unwrap();
    handle.join().unwrap();
    assert_eq!(ranked[0].id, "pay");
    assert!((ranked[0].score - 0.97).abs() < 1e-12);

    // 2. Fail-closed em HTTP 500 quando não há fallback configurado.
    let err_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let err_addr = err_listener.local_addr().unwrap();
    let err_handle = thread::spawn(move || {
        let (mut stream, _) = err_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        stream
            .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });

    let fail_closed =
        CrossEncoderHttpReranker::new(format!("http://{err_addr}/rerank"), Duration::from_secs(2))
            .unwrap();
    assert!(fail_closed
        .rerank("pagamento aprovação", hits.clone(), &index)
        .is_err());
    err_handle.join().unwrap();

    // 3. Fallback determinístico para CalibratedScoreReranker em HTTP 500.
    let fb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_handle = thread::spawn(move || {
        let (mut stream, _) = fb_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        stream
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });

    let with_fallback =
        CrossEncoderHttpReranker::new(format!("http://{fb_addr}/rerank"), Duration::from_secs(2))
            .unwrap()
            .with_calibrated_fallback();
    let fallback_ranked = with_fallback
        .rerank("pagamento aprovação", hits, &index)
        .unwrap();
    fb_handle.join().unwrap();
    assert_eq!(fallback_ranked[0].id, "pay");
}

#[cfg(feature = "cross-encoder-onnx")]
#[test]
fn onnx_reranker_scores_query_document_pairs() {
    use arkhe_rag::onnx_reranker::{
        build_canonical_cross_encoder_onnx_bytes, canonical_cross_encoder_onnx_sha256,
        OnnxCrossEncoderReranker,
    };
    use arkhe_rag::retrieval::{default_reranker, PinnedRerankerModel, RerankerError};

    let index = Bm25Index::new(corpus(), 1.2, 0.75).unwrap();
    let onnx_bytes = build_canonical_cross_encoder_onnx_bytes();
    let expected_sha256 = canonical_cross_encoder_onnx_sha256();

    // 1. Fail-closed: sob `--features cross-encoder-onnx`, default_reranker(None) substitui
    // OverlapReranker e recusa operar sem artefato ONNX pinado por SHA-256.
    assert!(matches!(
        default_reranker(None),
        Err(RerankerError::MissingPinnedModel)
    ));

    // 2. Fail-closed: digest SHA-256 divergente deve ser rejeitado antes da carga no `ort`.
    let bad_digest = "0".repeat(64);
    assert!(matches!(
        OnnxCrossEncoderReranker::from_bytes(&onnx_bytes, &bad_digest, 256),
        Err(RerankerError::Sha256Mismatch { .. })
    ));

    // 3. Persistir artefato ONNX temporário e carregar via PinnedRerankerModel + default_reranker.
    let tmp_path = std::env::temp_dir().join(format!(
        "arkhe-rag-cross-encoder-{}.onnx",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &onnx_bytes).expect("gravar artefato ONNX temporário");
    let pin = PinnedRerankerModel::new(&tmp_path, &expected_sha256).expect("pin SHA-256 válido");
    let reranker = default_reranker(Some(&pin)).expect("carregar reranker ONNX via ort");
    let _ = std::fs::remove_file(&tmp_path);

    assert_eq!(reranker.model_sha256(), Some(expected_sha256.as_str()));

    // 4. Inferência cross-encoder real via `ort` pontua pares (query, documento) relevantes acima
    // de documentos irrelevantes, elevando MRR e nDCG via AsyncReranker.
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime tokio single-thread");
    let pairs = [
        ("pagamento aprovação", "logs", "pay"),
        ("consentimento exportação", "pay", "export"),
        ("logs evidência", "export", "logs"),
    ];
    let mut mrr_before = 0.0;
    let mut mrr_after = 0.0;
    let mut ndcg_before = 0.0;
    let mut ndcg_after = 0.0;

    for (query, wrong, relevant) in pairs {
        let hits = vec![
            Hit {
                id: wrong.into(),
                score: 0.02,
            },
            Hit {
                id: relevant.into(),
                score: 0.01,
            },
        ];
        let ranked = rt
            .block_on(reranker.rerank_async(query, hits.clone(), &index))
            .expect("rerank_async ONNX deve suceder");
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].id, relevant);
        assert!(
            ranked[0].score > ranked[1].score,
            "score ONNX do par relevante ({}) deve superar o irrelevante ({})",
            ranked[0].score,
            ranked[1].score
        );
        assert!(ranked.iter().all(|h| h.score.is_finite()));

        let rank_before = hits.iter().position(|h| h.id == relevant).unwrap() + 1;
        let rank_after = ranked.iter().position(|h| h.id == relevant).unwrap() + 1;
        mrr_before += 1.0 / rank_before as f64;
        mrr_after += 1.0 / rank_after as f64;
        ndcg_before += 1.0 / ((rank_before + 1) as f64).log2();
        ndcg_after += 1.0 / ((rank_after + 1) as f64).log2();
    }

    assert_eq!(mrr_before / 3.0, 0.5);
    assert_eq!(mrr_after / 3.0, 1.0);
    assert!(ndcg_after > ndcg_before);

    // 5. Fail-closed: documento fora do snapshot imutável é rejeitado.
    assert!(rt
        .block_on(reranker.rerank_async(
            "pagamento",
            vec![Hit {
                id: "desconhecido".into(),
                score: 0.0
            }],
            &index
        ))
        .is_err());
}

#[cfg(feature = "cross-encoder-onnx")]
#[test]
fn onnx_reranker_session_pool_concurrent_inference() {
    use arkhe_rag::onnx_reranker::{
        build_canonical_cross_encoder_onnx_bytes, canonical_cross_encoder_onnx_sha256,
        extract_pair_features, OnnxCrossEncoderReranker, OnnxRerankerConfig,
        DEFAULT_SESSION_POOL_SIZE,
    };
    use arkhe_rag::retrieval::{AsyncReranker, PinnedRerankerModel, RerankerError};
    use std::sync::Arc;

    let onnx_bytes = build_canonical_cross_encoder_onnx_bytes();
    let expected_sha256 = canonical_cross_encoder_onnx_sha256();

    // 1. Fail-closed: session_pool_size == 0 e max_seq_len == 0 devem ser rejeitados.
    assert!(matches!(
        OnnxCrossEncoderReranker::from_bytes_with_config(
            &onnx_bytes,
            &expected_sha256,
            OnnxRerankerConfig::default().with_session_pool_size(0),
        ),
        Err(RerankerError::Inference(_))
    ));
    assert!(matches!(
        OnnxCrossEncoderReranker::from_bytes_with_config(
            &onnx_bytes,
            &expected_sha256,
            OnnxRerankerConfig::default().with_max_seq_len(0),
        ),
        Err(RerankerError::Inference(_))
    ));

    // 2. Default preserva session_pool_size == 1 para compatibilidade de memória.
    let single = OnnxCrossEncoderReranker::from_bytes(&onnx_bytes, &expected_sha256, 256)
        .expect("reranker default deve carregar");
    assert_eq!(single.session_pool_size(), DEFAULT_SESSION_POOL_SIZE);
    assert_eq!(single.session_pool_size(), 1);

    // 3. Carregamento via PinnedRerankerModel com pool bounded configurado.
    let tmp_path = std::env::temp_dir().join(format!(
        "arkhe-rag-cross-encoder-pool-{}.onnx",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &onnx_bytes).expect("gravar artefato ONNX temporário");
    let pin = PinnedRerankerModel::new(&tmp_path, &expected_sha256).expect("pin SHA-256 válido");
    let pooled = Arc::new(
        OnnxCrossEncoderReranker::from_pin_with_pool_size(&pin, 4)
            .expect("carregar reranker ONNX com pool bounded de 4 sessões"),
    );
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(pooled.session_pool_size(), 4);

    // 4. Baseline single-thread para validar paridade exata sob concorrência multi-task.
    let index = Arc::new(Bm25Index::new(corpus(), 1.2, 0.75).unwrap());
    let cases = [
        ("pagamento aprovação", "logs", "pay"),
        ("consentimento exportação", "pay", "export"),
        ("logs evidência", "export", "logs"),
    ];
    let baseline: Vec<Vec<Hit>> = cases
        .iter()
        .map(|(query, wrong, relevant)| {
            let hits = vec![
                Hit {
                    id: (*wrong).into(),
                    score: 0.02,
                },
                Hit {
                    id: (*relevant).into(),
                    score: 0.01,
                },
            ];
            single
                .rerank_checked(query, hits, &index)
                .expect("baseline single-thread deve suceder")
        })
        .collect();

    // 5. Execução concorrente multi-task compartilhando o pool bounded via AsyncReranker e score_pairs.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .build()
        .expect("runtime tokio multi-thread");

    rt.block_on(async {
        let mut handles = Vec::with_capacity(24);
        for task_idx in 0..24usize {
            let case_idx = task_idx % cases.len();
            let (query, wrong, relevant) = cases[case_idx];
            let expected = baseline[case_idx].clone();
            let reranker = Arc::clone(&pooled);
            let idx = Arc::clone(&index);

            handles.push(tokio::spawn(async move {
                let hits = vec![
                    Hit {
                        id: wrong.into(),
                        score: 0.02,
                    },
                    Hit {
                        id: relevant.into(),
                        score: 0.01,
                    },
                ];
                let ranked = reranker
                    .rerank_async(query, hits, &idx)
                    .await
                    .expect("rerank_async concorrente deve suceder");
                assert_eq!(ranked.len(), expected.len());
                assert_eq!(ranked[0].id, relevant);
                for (got, want) in ranked.iter().zip(expected.iter()) {
                    assert_eq!(got.id, want.id);
                    assert!(got.score.is_finite());
                    assert!(
                        (got.score - want.score).abs() <= 1e-12,
                        "divergência numérica sob concorrência: got={} want={}",
                        got.score,
                        want.score
                    );
                }

                // Também exercita a via síncrona `score_pairs` no mesmo pool.
                let doc_rel = idx.document(relevant).unwrap().text.as_str();
                let doc_wrong = idx.document(wrong).unwrap().text.as_str();
                let scores = reranker
                    .score_pairs(query, &[doc_wrong, doc_rel])
                    .expect("score_pairs concorrente deve suceder");
                assert_eq!(scores.len(), 2);
                assert!(scores[1] > scores[0]);
            }));
        }

        for handle in handles {
            handle
                .await
                .expect("tarefa concorrente não deve entrar em pânico");
        }
    });

    // 6. Sanidade determinística de extract_pair_features (vazio, curto < 3 chars, Unicode).
    assert_eq!(extract_pair_features("", "documento"), [0.0; 8]);
    assert_eq!(extract_pair_features("consulta", ""), [0.0; 8]);
    let short_match = extract_pair_features("oi", "oi");
    assert_eq!(short_match[0], 1.0);
    assert_eq!(short_match[7], 1.0);
    let short_diff = extract_pair_features("oi", "ok");
    assert_eq!(short_diff[7], 0.0);
    let unicode_match = extract_pair_features("aprovação ação", "aprovação ação válida");
    assert!(unicode_match[0] > 0.99);
    assert!(unicode_match[7] > 0.0 && unicode_match[7] <= 1.0);
}

#[test]
fn hybrid_retrieval_excludes_expired_tombstoned_and_redacts_pii_chunks() {
    use arkhe_rag::{
        ChunkRetentionMetadata, LgpdTombstoneStore, TenantChaffGuard, TenantIngestionPolicy,
        TombstoneRegistry, REDACTED_CNPJ_PLACEHOLDER, REDACTED_CPF_PLACEHOLDER,
        REDACTED_EMAIL_PLACEHOLDER, REDACTED_PHONE_PLACEHOLDER,
    };

    let now_ms = 1_760_000_000_000_u64;

    let mut docs = vec![
        Document::with_retention(
            "doc-active",
            "Relatorio financeiro auditoria aprovacao titular CPF 123.456.789-00 empresa CNPJ 12.345.678/0001-95 contato maria.silva@exemplo.com.br telefone (11) 98765-4321.",
            ChunkRetentionMetadata::default()
                .with_expires_at_ms(now_ms + 60_000)
                .with_legal_basis("consentimento")
                .with_subject_id("titular-ativo"),
        ),
        Document::with_retention(
            "doc-expired",
            "Relatorio financeiro auditoria historico expirado sujeito a descarte obrigatorio LGPD.",
            ChunkRetentionMetadata::default()
                .with_expires_at_ms(now_ms)
                .with_legal_basis("execucao_contrato")
                .with_subject_id("titular-expirado"),
        ),
        Document::with_retention(
            "doc-tombstoned-id",
            "Relatorio financeiro auditoria marcado com tombstone direto por identificador do documento.",
            ChunkRetentionMetadata::default()
                .with_expires_at_ms(now_ms + 120_000)
                .with_legal_basis("consentimento")
                .with_subject_id("titular-preservado"),
        ),
        Document::with_retention(
            "doc-tombstoned-subject",
            "Relatorio financeiro auditoria vinculado a titular que exerceu eliminacao LGPD art 18 VI.",
            ChunkRetentionMetadata::default()
                .with_legal_basis("consentimento")
                .with_subject_id("titular-revogado"),
        ),
    ];

    // 1. Admissão via TenantChaffGuard redige PII brasileira de forma determinística e emite recibo.
    let policy = TenantIngestionPolicy::default();
    let mut guard = TenantChaffGuard::new(policy.clone()).unwrap();
    let report = guard
        .admit_documents("tenant-lgpd", &mut docs)
        .expect("lote LGPD deve ser admitido apos redacao");
    assert_eq!(report.admitted_chunks, 4);
    assert_eq!(report.pii_redaction.cpf_redacted, 1);
    assert_eq!(report.pii_redaction.cnpj_redacted, 1);
    assert_eq!(report.pii_redaction.email_redacted, 1);
    assert_eq!(report.pii_redaction.phone_redacted, 1);
    assert_eq!(report.pii_redaction.total_redacted(), 4);

    let active_text = &docs[0].text;
    assert!(!active_text.contains("123.456.789-00"));
    assert!(!active_text.contains("12.345.678/0001-95"));
    assert!(!active_text.contains("maria.silva@exemplo.com.br"));
    assert!(!active_text.contains("(11) 98765-4321"));
    assert!(active_text.contains(REDACTED_CPF_PLACEHOLDER));
    assert!(active_text.contains(REDACTED_CNPJ_PLACEHOLDER));
    assert!(active_text.contains(REDACTED_EMAIL_PLACEHOLDER));
    assert!(active_text.contains(REDACTED_PHONE_PLACEHOLDER));

    // 2. Indexação via Bm25Index::new_for_tenant também garante redação automática de PII.
    let tenant_index = Bm25Index::new_for_tenant(
        "tenant-lgpd-direct",
        vec![Document::new(
            "direct-1",
            "Atendimento titular CPF 987.654.321-10 e-mail joao@empresa.com.br telefone +55 21 99876-5432.",
        )],
        1.2,
        0.75,
        &policy,
    )
    .expect("indexacao por tenant deve redigir PII");
    let indexed_direct = tenant_index.document("direct-1").unwrap();
    assert!(!indexed_direct.text.contains("987.654.321-10"));
    assert!(!indexed_direct.text.contains("joao@empresa.com.br"));
    assert!(!indexed_direct.text.contains("+55 21 99876-5432"));

    // 3. Filtro fail-closed em HybridRetriever::retrieve_at exclui expirados e tombstones antes do RRF.
    let index = Bm25Index::new(docs, 1.2, 0.75).unwrap();
    let hybrid = HybridRetriever::new(index, 60, 10).unwrap();
    let mut tombstones = TombstoneRegistry::new();
    tombstones.tombstone_document("doc-tombstoned-id");
    tombstones.tombstone_subject("titular-revogado");

    let hits = hybrid
        .retrieve_at(
            "relatorio financeiro auditoria",
            Ok(ids(&[
                "doc-expired",
                "doc-tombstoned-id",
                "doc-tombstoned-subject",
                "doc-active",
            ])),
            now_ms,
            &tombstones,
        )
        .expect("retrieve_at deve filtrar expirados e tombstones sem falhar");

    let hit_ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(
        hit_ids,
        vec!["doc-active"],
        "chunks expirados ou com tombstone por doc_id/subject_id nunca devem ser retornados"
    );

    // Verifica que o chunk recuperado não expõe PII em texto claro.
    let retrieved_doc = hybrid.lexical.document(&hits[0].id).unwrap();
    assert!(!retrieved_doc.text.contains("123.456.789-00"));
    assert!(!retrieved_doc.text.contains("maria.silva@exemplo.com.br"));

    // 4. Fail-closed: ao avançar o relógio além do TTL, doc-active também é excluído.
    let expired_hits = hybrid
        .retrieve_at(
            "relatorio financeiro auditoria",
            Ok(ids(&["doc-active"])),
            now_ms + 60_000,
            &tombstones,
        )
        .expect("retrieve_at apos expiracao deve retornar lista vazia");
    assert!(expired_hits.is_empty());

    // 5. Fail-closed: ID desconhecido no ranker denso continua sendo rejeitado.
    assert!(hybrid
        .retrieve_at(
            "relatorio financeiro auditoria",
            Ok(ids(&["doc-desconhecido"])),
            now_ms,
            &tombstones,
        )
        .is_err());
}

#[cfg(feature = "cross-encoder-onnx")]
#[test]
fn onnx_reranker_async_does_not_block_single_thread_tokio_runtime() {
    use arkhe_rag::onnx_reranker::build_canonical_cross_encoder_reranker;
    use arkhe_rag::retrieval::AsyncReranker;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;

    let index = Arc::new(Bm25Index::new(corpus(), 1.2, 0.75).unwrap());
    let reranker = Arc::new(build_canonical_cross_encoder_reranker().expect("reranker ONNX"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime tokio current_thread");

    rt.block_on(async move {
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_bg = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(1)).await;
                ticks_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let hits = vec![
            Hit {
                id: "logs".into(),
                score: 0.02,
            },
            Hit {
                id: "pay".into(),
                score: 0.01,
            },
        ];

        let mut handles = Vec::new();
        for _ in 0..4 {
            let r = Arc::clone(&reranker);
            let idx = Arc::clone(&index);
            let h = hits.clone();
            handles.push(tokio::spawn(async move {
                r.rerank_async("pagamento aprovação", h, &idx).await
            }));
        }

        for handle in handles {
            let ranked = handle
                .await
                .expect("task rerank_async não deve entrar em pânico")
                .expect("rerank_async ONNX deve suceder");
            assert_eq!(ranked[0].id, "pay");
            assert!(ranked[0].score > ranked[1].score);
        }

        ticker.await.expect("task de timer irmã deve concluir");
        assert_eq!(ticks.load(Ordering::SeqCst), 5);
    });
}

#[test]
fn cross_encoder_http_reranker_reuses_keep_alive_connection_and_nonblocking_async() {
    use arkhe_rag::retrieval::{
        AsyncReranker, CrossEncoderHttpReranker, CrossEncoderResponse, CrossEncoderScoredDoc,
    };
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    use std::thread;
    use std::time::Duration;

    let index = Bm25Index::new(corpus(), 1.2, 0.75).unwrap();
    let hits = vec![
        Hit {
            id: "logs".into(),
            score: 0.02,
        },
        Hit {
            id: "pay".into(),
            score: 0.01,
        },
    ];

    // 1. Reutilização de conexão HTTP/1.1 keep-alive (accept() == 1 para 4 consultas sync + async).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        accept_count_srv.fetch_add(1, Ordering::SeqCst);
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;

        let payload = serde_json::to_string(&CrossEncoderResponse {
            results: vec![
                CrossEncoderScoredDoc {
                    id: "pay".into(),
                    score: 0.91,
                },
                CrossEncoderScoredDoc {
                    id: "logs".into(),
                    score: 0.14,
                },
            ],
        })
        .unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
            payload.len()
        );

        for _ in 0..4 {
            let mut content_len = 0usize;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0, "cliente fechou conexão keep-alive antes do esperado");
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap();
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).unwrap();
            writer.write_all(resp.as_bytes()).unwrap();
            writer.flush().unwrap();
        }
    });

    let reranker =
        CrossEncoderHttpReranker::new(format!("http://{addr}/rerank"), Duration::from_secs(2))
            .unwrap();

    // 2 consultas síncronas
    for _ in 0..2 {
        let ranked = reranker
            .rerank("pagamento aprovação", hits.clone(), &index)
            .unwrap();
        assert_eq!(ranked[0].id, "pay");
    }

    // 2 consultas assíncronas reutilizando a mesma conexão do pool
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        for _ in 0..2 {
            let ranked = reranker
                .rerank_async("pagamento aprovação", hits.clone(), &index)
                .await
                .unwrap();
            assert_eq!(ranked[0].id, "pay");
        }
    });

    server.join().unwrap();
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        1,
        "CrossEncoderHttpReranker deve reutilizar uma única conexão TCP via keep-alive"
    );

    // 2. Runtime Tokio single-thread (`current_thread`): timer irmão dispara antes de rerank_async
    //    lento terminar, comprovando execução fora da thread worker via spawn_blocking.
    let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_server = thread::spawn(move || {
        let (mut stream, _) = slow_listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        thread::sleep(Duration::from_millis(80));
        let payload = serde_json::to_string(&CrossEncoderResponse {
            results: vec![
                CrossEncoderScoredDoc {
                    id: "pay".into(),
                    score: 0.95,
                },
                CrossEncoderScoredDoc {
                    id: "logs".into(),
                    score: 0.10,
                },
            ],
        })
        .unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let slow_reranker =
        CrossEncoderHttpReranker::new(format!("http://{slow_addr}/rerank"), Duration::from_secs(2))
            .unwrap();
    let timer_fired_before_rerank = Arc::new(AtomicBool::new(false));
    let timer_flag = Arc::clone(&timer_fired_before_rerank);

    rt.block_on(async {
        let rerank_done = Arc::new(AtomicBool::new(false));
        let rerank_done_timer = Arc::clone(&rerank_done);
        let timer_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if !rerank_done_timer.load(Ordering::SeqCst) {
                timer_flag.store(true, Ordering::SeqCst);
            }
        });

        let ranked = slow_reranker
            .rerank_async("pagamento aprovação", hits.clone(), &index)
            .await
            .unwrap();
        rerank_done.store(true, Ordering::SeqCst);
        timer_task.await.unwrap();
        assert_eq!(ranked[0].id, "pay");
    });
    slow_server.join().unwrap();
    assert!(
        timer_fired_before_rerank.load(Ordering::SeqCst),
        "rerank_async não pode bloquear timers/tasks irmãs em runtime Tokio current_thread"
    );

    // 3. Recuperação transparente quando o servidor fecha uma conexão idle do pool.
    let stale_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stale_addr = stale_listener.local_addr().unwrap();
    let stale_accepts = Arc::new(AtomicUsize::new(0));
    let stale_accepts_srv = Arc::clone(&stale_accepts);
    let stale_server = thread::spawn(move || {
        let payload = serde_json::to_string(&CrossEncoderResponse {
            results: vec![
                CrossEncoderScoredDoc {
                    id: "pay".into(),
                    score: 0.88,
                },
                CrossEncoderScoredDoc {
                    id: "logs".into(),
                    score: 0.22,
                },
            ],
        })
        .unwrap();
        // Responde anunciando keep-alive, mas fecha o socket logo depois; na segunda chamada o
        // cliente deve detectar EOF/reset na conexão idle e reconectar automaticamente.
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
            payload.len()
        );
        for _ in 0..2 {
            let (mut stream, _) = stale_listener.accept().unwrap();
            stale_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream.write_all(resp.as_bytes()).unwrap();
            drop(stream);
        }
    });

    let stale_reranker = CrossEncoderHttpReranker::new(
        format!("http://{stale_addr}/rerank"),
        Duration::from_secs(2),
    )
    .unwrap();
    let r1 = stale_reranker
        .rerank("pagamento aprovação", hits.clone(), &index)
        .unwrap();
    let r2 = stale_reranker
        .rerank("pagamento aprovação", hits, &index)
        .unwrap();
    stale_server.join().unwrap();
    assert_eq!(r1[0].id, "pay");
    assert_eq!(r2[0].id, "pay");
    assert_eq!(stale_accepts.load(Ordering::SeqCst), 2);
}

#[test]
fn tenant_chaff_guard_admit_texts_atomic_rollback_with_large_history() {
    use arkhe_rag::{ChaffRejectionReason, TenantChaffGuard, TenantIngestionPolicy};

    let policy = TenantIngestionPolicy {
        max_chunks_per_window: 2_000,
        max_duplicate_chunks: 1,
        min_shannon_entropy_bits: 2.5,
        min_chars_for_entropy: 24,
        min_lexical_density: 0.35,
        min_tokens_for_density: 8,
    };
    let mut guard = TenantChaffGuard::new(policy).unwrap();

    // Popula histórico grande (1.000 chunks únicos) no tenant.
    let history: Vec<String> = (0..1_000)
        .map(|i| {
            format!(
                "Registro auditável #{i:04} de liquidação Pix com recibo AFiR e prova MMR verificável no bloco {i}."
            )
        })
        .collect();
    let history_refs: Vec<&str> = history.iter().map(String::as_str).collect();
    let initial = guard
        .admit_texts("tenant-delta", history_refs)
        .expect("histórico inicial legítimo deve ser admitido");
    assert_eq!(initial.admitted_chunks, 1_000);
    assert_eq!(initial.unique_content_hashes, 1_000);

    // Lote misto: 3 chunks válidos novos + 1 chunk duplicado do histórico no final.
    let valid_new = [
        "Auditoria complementar alfa-901 confirma integridade de checkpoint assinado Ed25519.",
        "Auditoria complementar beta-902 valida política fail-closed de retenção LGPD.",
        "Auditoria complementar gama-903 verifica âncora criptográfica de recibo pós-quântico.",
    ];
    let mixed_batch = [
        valid_new[0],
        valid_new[1],
        valid_new[2],
        history[500].as_str(), // duplicata exata do histórico -> deve rejeitar o lote inteiro
    ];
    let err = guard
        .admit_texts("tenant-delta", mixed_batch)
        .expect_err("lote com duplicata no final deve falhar atomicamente");
    assert_eq!(err.reason, ChaffRejectionReason::DuplicateFlood);

    // Rollback atômico: nenhum dos 3 chunks válidos do lote rejeitado pode ter sido commitado.
    // Reenviá-los agora (com max_duplicate_chunks == 1) deve suceder sem colisão!
    let retry_report = guard
        .admit_texts("tenant-delta", valid_new)
        .expect("rollback atômico deve preservar estado intacto para reenvio legítimo");
    assert_eq!(retry_report.admitted_chunks, 3);
    assert_eq!(retry_report.unique_content_hashes, 1_003);
}

#[cfg(feature = "cross-encoder-onnx")]
#[test]
fn onnx_reranker_async_offloads_inference_without_blocking_tokio_executor() {
    use arkhe_rag::onnx_reranker::build_canonical_cross_encoder_reranker;
    use arkhe_rag::retrieval::AsyncReranker;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    let mut docs = corpus();
    for i in 0..24 {
        docs.push(Document::new(
            format!("bg-{i}"),
            format!(
                "Registro operacional auxiliar numero {i} sobre telemetria e auditoria periodica."
            ),
        ));
    }
    let index = Bm25Index::new(docs, 1.2, 0.75).unwrap();
    let reranker = build_canonical_cross_encoder_reranker().expect("carregar reranker ONNX");

    let mut hits: Vec<Hit> = (0..24)
        .map(|i| Hit {
            id: format!("bg-{i}"),
            score: 0.5,
        })
        .collect();
    hits.push(Hit {
        id: "pay".into(),
        score: 0.01,
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime tokio single-thread");

    let (ranked, ticks_during_rerank) = rt.block_on(async {
        let done = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicUsize::new(0));
        let done_clone = Arc::clone(&done);
        let ticks_clone = Arc::clone(&ticks);

        let ticker = tokio::spawn(async move {
            while !done_clone.load(Ordering::Acquire) {
                ticks_clone.fetch_add(1, Ordering::AcqRel);
                tokio::task::yield_now().await;
            }
        });

        let mut last_ranked = Vec::new();
        for _ in 0..4 {
            last_ranked = reranker
                .rerank_async("pagamento aprovação", hits.clone(), &index)
                .await
                .expect("rerank_async ONNX deve suceder sem bloquear worker Tokio");
        }

        done.store(true, Ordering::Release);
        ticker.await.expect("tarefa concorrente no executor Tokio");
        (last_ranked, ticks.load(Ordering::Acquire))
    });

    assert!(
        ticks_during_rerank > 0,
        "rerank_async deve liberar a thread worker do Tokio via spawn_blocking (ticks={ticks_during_rerank})"
    );
    assert_eq!(ranked[0].id, "pay");
    assert!(ranked.iter().all(|h| h.score.is_finite()));
}

#[test]
fn tenant_chaff_guard_delta_staging_rolls_back_atomically_across_batches() {
    use arkhe_rag::retrieval::{ChaffRejectionReason, TenantChaffGuard, TenantIngestionPolicy};

    let policy = TenantIngestionPolicy {
        max_chunks_per_window: 5,
        max_duplicate_chunks: 1,
        ..TenantIngestionPolicy::default()
    };
    let mut guard = TenantChaffGuard::new(policy).unwrap();

    // 1. Admissão inicial constrói histórico no tenant.
    let initial = guard
        .admit_texts(
            "tenant-delta",
            [
                "Política de pagamentos Pix exige aprovação humana obrigatória acima do limiar.",
                "Recibos AFiR utilizam assinatura pós-quântica ML-DSA-65 conforme FIPS 204.",
            ],
        )
        .expect("lote inicial válido deve ser admitido");
    assert_eq!(initial.admitted_chunks, 2);
    assert_eq!(initial.unique_content_hashes, 2);

    // 2. Lote misto com item válido seguido de duplicata do lote anterior deve falhar fechado
    //    e fazer rollback atômico (sem vazar o item válido para o estado do tenant).
    let staged_valid = "Inclusão de chunks verificáveis é ancorada em raiz MMR autenticada.";
    let dup_err = guard
        .admit_texts(
            "tenant-delta",
            [
                staged_valid,
                "Política de pagamentos Pix exige aprovação humana obrigatória acima do limiar.",
            ],
        )
        .unwrap_err();
    assert_eq!(dup_err.reason, ChaffRejectionReason::DuplicateFlood);

    // 3. Lote misto com item válido seguido de quase-duplicata também deve fazer rollback atômico.
    let near_err = guard
        .admit_texts(
            "tenant-delta",
            [
                staged_valid,
                "RECIBOS   AFiR, utilizam assinatura pós-quântica ML-DSA-65 conforme FIPS 204!!!",
            ],
        )
        .unwrap_err();
    assert_eq!(near_err.reason, ChaffRejectionReason::NearDuplicateFlood);

    // 4. Lote misto com item válido seguido de chaff de baixa entropia deve fazer rollback atômico.
    let chaff_err = guard
        .admit_texts(
            "tenant-delta",
            [staged_valid, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
        )
        .unwrap_err();
    assert_eq!(chaff_err.reason, ChaffRejectionReason::LowEntropyChaff);

    // 5. Como os lotes rejeitados sofreram rollback atômico, `staged_valid` ainda não consta
    //    no histórico e a cota restante da janela permanece intacta (2 usados de 5).
    let admitted_after_rollback = guard
        .admit_texts(
            "tenant-delta",
            [
                staged_valid,
                "Exportação de dados pessoais sob LGPD exige consentimento explícito revogável.",
                "Monitoramento Prometheus SOC detecta anomalias de latência e saturação.",
            ],
        )
        .expect("lote válido após rollbacks deve ser admitido integralmente");
    assert_eq!(admitted_after_rollback.admitted_chunks, 3);
    assert_eq!(admitted_after_rollback.unique_content_hashes, 5);

    // 6. Janela agora está exatamente cheia (5/5): próximo lote deve estourar cota.
    let quota_err = guard
        .admit_texts(
            "tenant-delta",
            ["Sexto documento técnico distinto que excede a cota configurada da janela."],
        )
        .unwrap_err();
    assert_eq!(quota_err.reason, ChaffRejectionReason::WindowQuotaExceeded);

    // 7. Acumulação entre lotes quando max_duplicate_chunks = 2: 2ª cópia passa, 3ª falha.
    let multi_dup_policy = TenantIngestionPolicy {
        max_chunks_per_window: 10,
        max_duplicate_chunks: 2,
        ..TenantIngestionPolicy::default()
    };
    let mut multi_guard = TenantChaffGuard::new(multi_dup_policy).unwrap();
    let repeated = "Auditoria contínua de integridade criptográfica para pipelines RAG.";
    multi_guard.admit_texts("tenant-dup2", [repeated]).unwrap();
    multi_guard.admit_texts("tenant-dup2", [repeated]).unwrap();
    let third_err = multi_guard
        .admit_texts(
            "tenant-dup2",
            [
                "Documento inédito descartado pelo rollback da terceira cópia.",
                repeated,
            ],
        )
        .unwrap_err();
    assert_eq!(third_err.reason, ChaffRejectionReason::DuplicateFlood);
    // O documento inédito do lote rejeitado ainda pode ser admitido depois.
    let recovered = multi_guard
        .admit_texts(
            "tenant-dup2",
            ["Documento inédito descartado pelo rollback da terceira cópia."],
        )
        .unwrap();
    assert_eq!(recovered.admitted_chunks, 1);
    assert_eq!(recovered.unique_content_hashes, 2);
}

#[test]
fn test_cross_encoder_rejects_crlf_userinfo_and_non_loopback_private_ip() {
    use arkhe_rag::retrieval::CrossEncoderHttpReranker;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::thread;
    use std::time::Duration;

    // 1. Rejeita CRLF/controles, userinfo, HTTP não-loopback, IPs privados/RFC1918 e metadata.
    for forbidden_endpoint in [
        "http://127.0.0.1:8080/rerank\r\nX-Injected: 1",
        "http://127.0.0.1:8080/rerank\nHost: evil.example",
        "http://127.0.0.1:80@169.254.169.254/rerank",
        "http://user:pass@127.0.0.1:8080/rerank",
        "https://user:pass@reranker.example.com/rerank",
        "http://10.0.0.1:8080/rerank",
        "http://172.16.0.1:8080/rerank",
        "http://192.168.1.1:8080/rerank",
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/rerank",
        "https://10.0.0.1/rerank",
        "https://192.168.1.1/rerank",
        "https://[fe80::1]/rerank",
        "https://[::ffff:169.254.169.254]/rerank",
        "https://metadata.google.internal/rerank",
        "http://reranker.example.com/rerank",
    ] {
        assert!(
            CrossEncoderHttpReranker::new(forbidden_endpoint, Duration::from_secs(2)).is_err(),
            "CrossEncoderHttpReranker deve rejeitar endpoint inseguro: {forbidden_endpoint}"
        );
    }

    // 2. Redirecionamento 302 não pode ser seguido pelo cliente HTTP gerenciado.
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_hits_srv = Arc::clone(&target_hits);
    let target_server = thread::spawn(move || {
        target_listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if let Ok((mut stream, _)) = target_listener.accept() {
                target_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let body = r#"{"results":[{"id":"pay","score":0.9},{"id":"logs","score":0.1}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    let redirect_server = thread::spawn(move || {
        if let Ok((mut stream, _)) = redirect_listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/rerank\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let index = Bm25Index::new(corpus(), 1.2, 0.75).unwrap();
    let hits = vec![
        Hit {
            id: "logs".into(),
            score: 0.02,
        },
        Hit {
            id: "pay".into(),
            score: 0.01,
        },
    ];
    let reranker = CrossEncoderHttpReranker::new(
        format!("http://{redirect_addr}/rerank"),
        Duration::from_secs(2),
    )
    .unwrap();
    assert!(
        reranker.rerank("pagamento", hits, &index).is_err(),
        "redirect 302 deve falhar fechado no CrossEncoderHttpReranker"
    );
    redirect_server.join().unwrap();
    target_server.join().unwrap();
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "CrossEncoderHttpReranker não pode seguir redirecionamento 302"
    );
}

#[test]
fn strict_json_checker_rejects_nfc_colliding_keys() {
    use arkhe_rag::retrieval::{from_strict_json_slice, from_strict_json_str};

    let root_nfc_collision = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
    let err_str = from_strict_json_str::<serde_json::Value>(root_nfc_collision)
        .expect_err("from_strict_json_str deve rejeitar colisão NFC na raiz");
    assert!(
        err_str.contains("chave JSON duplicada"),
        "mensagem inesperada em from_strict_json_str: {err_str}"
    );

    let err_slice = from_strict_json_slice::<serde_json::Value>(root_nfc_collision.as_bytes())
        .expect_err("from_strict_json_slice deve rejeitar colisão NFC na raiz");
    assert!(
        err_slice.contains("chave JSON duplicada"),
        "mensagem inesperada em from_strict_json_slice: {err_slice}"
    );

    let nested_nfc_collision = "{\"outer\":{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}}";
    let err_nested_str = from_strict_json_str::<serde_json::Value>(nested_nfc_collision)
        .expect_err("from_strict_json_str deve rejeitar colisão NFC em objeto aninhado");
    assert!(
        err_nested_str.contains("chave JSON duplicada"),
        "mensagem inesperada em objeto aninhado (str): {err_nested_str}"
    );

    let err_nested_slice =
        from_strict_json_slice::<serde_json::Value>(nested_nfc_collision.as_bytes())
            .expect_err("from_strict_json_slice deve rejeitar colisão NFC em objeto aninhado");
    assert!(
        err_nested_slice.contains("chave JSON duplicada"),
        "mensagem inesperada em objeto aninhado (slice): {err_nested_slice}"
    );

    // Objetos irmãos distintos podem reutilizar chaves com mesma forma NFC sem conflito.
    let valid_siblings = "[{\"caf\u{00e9}\":1},{\"cafe\u{0301}\":2}]";
    let parsed_str: serde_json::Value =
        from_strict_json_str(valid_siblings).expect("objetos irmãos válidos devem ser aceitos");
    let parsed_slice: serde_json::Value = from_strict_json_slice(valid_siblings.as_bytes())
        .expect("objetos irmãos válidos em slice devem ser aceitos");
    assert_eq!(parsed_str, parsed_slice);
}

#[test]
fn bm25_search_filtered_matches_full_scan_and_preserves_deterministic_tie_break() {
    let docs = vec![
        Document::new("doc-d", "auditoria pagamento recibo"),
        Document::new("doc-b", "auditoria pagamento recibo"),
        Document::new("doc-a", "auditoria pagamento recibo"),
        Document::new("doc-c", "auditoria pagamento recibo"),
        Document::new("doc-e", "auditoria pagamento recibo"),
        Document::new(
            "doc-top",
            "auditoria pagamento pagamento pagamento recibo consenso",
        ),
        Document::new("doc-mid", "auditoria pagamento consenso"),
        Document::new("doc-low", "auditoria"),
        Document::new("doc-empty", ""),
    ];
    let index = Bm25Index::new(docs.clone(), 1.2, 0.75).unwrap();
    let mut reversed_docs = docs;
    reversed_docs.reverse();
    let reversed_index = Bm25Index::new(reversed_docs, 1.2, 0.75).unwrap();

    // 1. Paridade exata entre search_filtered e full-scan + filtro pós-scan para vários k e predicados.
    let queries = [
        "auditoria pagamento recibo",
        "pagamento pagamento consenso",
        "auditoria",
        "termo-inexistente",
        "",
    ];
    for query in queries {
        let full = index.search(query, index.doc_count());
        for k in [0, 1, 2, 3, 5, 16] {
            let expected_all: Vec<(String, f64)> = full
                .iter()
                .take(k)
                .map(|hit| (hit.id.clone(), hit.score))
                .collect();
            assert_eq!(
                index.search_filtered(query, k, |_| true),
                expected_all,
                "paridade sem filtro falhou para query='{query}' k={k}"
            );

            let predicate = |id: &str| id != "doc-top" && id != "doc-a" && id != "doc-d";
            let expected_filtered: Vec<(String, f64)> = full
                .iter()
                .filter(|hit| predicate(&hit.id))
                .take(k)
                .map(|hit| (hit.id.clone(), hit.score))
                .collect();
            let got_filtered = index.search_filtered(query, k, predicate);
            assert_eq!(
                got_filtered, expected_filtered,
                "paridade com filtro falhou para query='{query}' k={k}"
            );
            assert_eq!(
                reversed_index.search_filtered(query, k, predicate),
                expected_filtered,
                "invariância à ordem de inserção falhou para query='{query}' k={k}"
            );

            assert!(
                index.search_filtered(query, k, |_| false).is_empty(),
                "predicado falso deve retornar lista vazia para query='{query}' k={k}"
            );
        }
    }

    // 2. Desempate determinístico (score desc, doc_id asc) quando scores são idênticos.
    let tied = index.search_filtered("auditoria pagamento recibo", 2, |id| {
        matches!(id, "doc-a" | "doc-b" | "doc-c" | "doc-d" | "doc-e") && id != "doc-a"
    });
    let tied_ids: Vec<&str> = tied.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(tied_ids, vec!["doc-b", "doc-c"]);
    assert_eq!(tied[0].1.to_bits(), tied[1].1.to_bits());
}

#[test]
fn calibrated_reranker_deterministic_parity_and_fail_closed_contract() {
    use arkhe_rag::retrieval::CalibratedScoreReranker;
    use std::collections::BTreeSet;

    fn reference_rerank(
        weights: (f64, f64, f64, f64),
        query: &str,
        hits: &[Hit],
        index: &Bm25Index,
    ) -> Vec<Hit> {
        let sum = weights.0 + weights.1 + weights.2 + weights.3;
        let (idf_w, bigram_w, density_w, rrf_w) = (
            weights.0 / sum,
            weights.1 / sum,
            weights.2 / sum,
            weights.3 / sum,
        );
        let query_tokens = tokenize(query);
        let query_unique: BTreeSet<&str> = query_tokens.iter().map(String::as_str).collect();
        let query_bigrams: BTreeSet<(&str, &str)> = query_tokens
            .windows(2)
            .map(|w| (w[0].as_str(), w[1].as_str()))
            .collect();

        let doc_count = index.doc_count() as f64;
        let term_idf = |term: &str| -> f64 {
            let df = index.term_df(term) as f64;
            (1.0 + (doc_count - df + 0.5).max(0.0) / (df + 0.5)).ln()
        };
        let total_query_idf: f64 = query_unique.iter().map(|t| term_idf(t)).sum();
        let max_rrf = hits.iter().map(|h| h.score).fold(0.0_f64, f64::max);

        let mut scored: Vec<(Hit, f64)> = hits
            .iter()
            .map(|hit| {
                let doc = index.document(&hit.id).unwrap();
                let doc_tokens = tokenize(&doc.text);
                let doc_unique: BTreeSet<&str> = doc_tokens.iter().map(String::as_str).collect();

                let idf_coverage = if total_query_idf > 0.0 {
                    let matched_idf: f64 = query_unique
                        .iter()
                        .filter(|t| doc_unique.contains(*t))
                        .map(|t| term_idf(t))
                        .sum();
                    (matched_idf / total_query_idf).clamp(0.0, 1.0)
                } else {
                    0.0
                };

                let bigram_coverage = if !query_bigrams.is_empty() {
                    let doc_bigrams: BTreeSet<(&str, &str)> = doc_tokens
                        .windows(2)
                        .map(|w| (w[0].as_str(), w[1].as_str()))
                        .collect();
                    let matched = query_bigrams.intersection(&doc_bigrams).count();
                    (matched as f64 / query_bigrams.len() as f64).clamp(0.0, 1.0)
                } else {
                    idf_coverage
                };

                let lexical_density = if !query_unique.is_empty() && !doc_unique.is_empty() {
                    let overlap = query_unique.intersection(&doc_unique).count() as f64;
                    (overlap / ((query_unique.len() as f64) * (doc_unique.len() as f64)).sqrt())
                        .clamp(0.0, 1.0)
                } else {
                    0.0
                };

                let rrf_norm = if max_rrf > 0.0 && hit.score > 0.0 {
                    (hit.score / max_rrf).clamp(0.0, 1.0)
                } else {
                    0.0
                };

                let calibrated = (idf_w * idf_coverage
                    + bigram_w * bigram_coverage
                    + density_w * lexical_density
                    + rrf_w * rrf_norm)
                    .clamp(0.0, 1.0);

                (
                    Hit {
                        id: hit.id.clone(),
                        score: calibrated,
                    },
                    hit.score,
                )
            })
            .collect();

        scored.sort_by(|(a, a_rrf), (b, b_rrf)| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b_rrf.total_cmp(a_rrf))
                .then_with(|| a.id.cmp(&b.id))
        });

        scored.into_iter().map(|(hit, _)| hit).collect()
    }

    let docs = vec![
        Document::new(
            "doc-rel",
            "Política de pagamentos Pix exige aprovação humana obrigatória e recibo AFiR assinado.",
        ),
        Document::new(
            "doc-rep",
            "pagamentos pagamentos pix pix aprovação aprovação política dados dados sistema",
        ),
        Document::new("doc-tie-b", "auditoria pagamento recibo consenso"),
        Document::new("doc-tie-a", "auditoria pagamento recibo consenso"),
        Document::new("doc-tie-c", "auditoria pagamento recibo consenso"),
        Document::new("doc-empty", ""),
        Document::new("doc-single", "pix"),
        Document::new("doc-other", "telemetria manutenção janela semanal logs"),
    ];
    let index = Bm25Index::new(docs, 1.2, 0.75).unwrap();

    let hits = vec![
        Hit {
            id: "doc-tie-b".into(),
            score: 0.030,
        },
        Hit {
            id: "doc-tie-a".into(),
            score: 0.030,
        },
        Hit {
            id: "doc-tie-c".into(),
            score: 0.045,
        },
        Hit {
            id: "doc-rep".into(),
            score: 0.025,
        },
        Hit {
            id: "doc-rel".into(),
            score: 0.015,
        },
        Hit {
            id: "doc-empty".into(),
            score: 0.0,
        },
        Hit {
            id: "doc-single".into(),
            score: -0.01,
        },
        Hit {
            id: "doc-other".into(),
            score: 0.020,
        },
    ];

    let reranker_configs = [
        (CalibratedScoreReranker::default(), (0.45, 0.25, 0.15, 0.15)),
        (
            CalibratedScoreReranker::new(0.50, 0.20, 0.15, 0.15).unwrap(),
            (0.50, 0.20, 0.15, 0.15),
        ),
    ];

    let queries = [
        "política pagamentos pix pagamentos pix aprovação humana",
        "auditoria pagamento recibo",
        "pix",
        "termo-inexistente outro-oov",
        "   ... --- !!! ",
        "",
    ];

    for (reranker, weights) in &reranker_configs {
        for query in queries {
            let expected = reference_rerank(*weights, query, &hits, &index);
            let got = reranker.rerank(query, hits.clone(), &index).unwrap();
            let got_repeat = reranker.rerank(query, hits.clone(), &index).unwrap();

            assert_eq!(got.len(), expected.len());
            for (actual, exp) in got.iter().zip(expected.iter()) {
                assert_eq!(
                    actual.id, exp.id,
                    "ordem divergente para query='{query}': got={got:?}, expected={expected:?}"
                );
                assert_eq!(
                    actual.score.to_bits(),
                    exp.score.to_bits(),
                    "score divergente para doc='{}' query='{query}': got={} expected={}",
                    actual.id,
                    actual.score,
                    exp.score
                );
            }
            for (first, second) in got.iter().zip(got_repeat.iter()) {
                assert_eq!(first.id, second.id);
                assert_eq!(first.score.to_bits(), second.score.to_bits());
            }
        }
    }

    // Contrato fail-closed: hits vazio, score não-finito e documento desconhecido.
    let default_reranker = CalibratedScoreReranker::default();
    assert!(default_reranker
        .rerank("pix", Vec::new(), &index)
        .unwrap()
        .is_empty());

    let nan_err = default_reranker
        .rerank(
            "pix",
            vec![Hit {
                id: "doc-rel".into(),
                score: f64::NAN,
            }],
            &index,
        )
        .unwrap_err();
    assert!(nan_err.contains("non-finite"));

    let inf_err = default_reranker
        .rerank(
            "pix",
            vec![Hit {
                id: "doc-rel".into(),
                score: f64::INFINITY,
            }],
            &index,
        )
        .unwrap_err();
    assert!(inf_err.contains("non-finite"));

    let unknown_err = default_reranker
        .rerank(
            "pix",
            vec![Hit {
                id: "doc-desconhecido".into(),
                score: 0.5,
            }],
            &index,
        )
        .unwrap_err();
    assert!(unknown_err.contains("unknown document"));
}

#[test]
fn calibrated_reranker_doc_unique_term_count_and_deterministic_parity() {
    use arkhe_rag::retrieval::CalibratedScoreReranker;
    use std::collections::BTreeSet;

    fn reference_rerank(query: &str, hits: &[Hit], index: &Bm25Index) -> Vec<Hit> {
        let query_tokens = tokenize(query);
        let query_unique: BTreeSet<&str> = query_tokens.iter().map(String::as_str).collect();
        let query_bigrams: BTreeSet<(&str, &str)> = query_tokens
            .windows(2)
            .map(|w| (w[0].as_str(), w[1].as_str()))
            .collect();

        let doc_count = index.doc_count() as f64;
        let term_idf = |term: &str| -> f64 {
            let df = index.term_df(term) as f64;
            (1.0 + (doc_count - df + 0.5).max(0.0) / (df + 0.5)).ln()
        };
        let total_query_idf: f64 = query_unique.iter().map(|t| term_idf(t)).sum();
        let max_rrf = hits.iter().map(|h| h.score).fold(0.0_f64, f64::max);

        // Pesos padrão do CalibratedScoreReranker::default(): 0.45, 0.25, 0.15, 0.15.
        let (idf_w, bi_w, den_w, rrf_w) = (0.45, 0.25, 0.15, 0.15);
        let mut scored: Vec<(Hit, f64)> = Vec::with_capacity(hits.len());
        for hit in hits {
            let doc = index.document(&hit.id).unwrap();
            let doc_tokens = tokenize(&doc.text);
            let doc_unique: BTreeSet<&str> = doc_tokens.iter().map(String::as_str).collect();

            let idf_coverage = if total_query_idf > 0.0 {
                let matched_idf: f64 = query_unique
                    .iter()
                    .filter(|t| doc_unique.contains(*t))
                    .map(|t| term_idf(t))
                    .sum();
                (matched_idf / total_query_idf).clamp(0.0, 1.0)
            } else {
                0.0
            };

            let bigram_coverage = if !query_bigrams.is_empty() {
                let doc_bigrams: BTreeSet<(&str, &str)> = doc_tokens
                    .windows(2)
                    .map(|w| (w[0].as_str(), w[1].as_str()))
                    .collect();
                let matched = query_bigrams.intersection(&doc_bigrams).count();
                (matched as f64 / query_bigrams.len() as f64).clamp(0.0, 1.0)
            } else {
                idf_coverage
            };

            let lexical_density = if !query_unique.is_empty() && !doc_unique.is_empty() {
                let overlap = query_unique.intersection(&doc_unique).count() as f64;
                (overlap / ((query_unique.len() as f64) * (doc_unique.len() as f64)).sqrt())
                    .clamp(0.0, 1.0)
            } else {
                0.0
            };

            let rrf_norm = if max_rrf > 0.0 && hit.score > 0.0 {
                (hit.score / max_rrf).clamp(0.0, 1.0)
            } else {
                0.0
            };

            let calibrated = (idf_w * idf_coverage
                + bi_w * bigram_coverage
                + den_w * lexical_density
                + rrf_w * rrf_norm)
                .clamp(0.0, 1.0);
            scored.push((
                Hit {
                    id: hit.id.clone(),
                    score: calibrated,
                },
                hit.score,
            ));
        }

        scored.sort_by(|(a, a_rrf), (b, b_rrf)| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b_rrf.total_cmp(a_rrf))
                .then_with(|| a.id.cmp(&b.id))
        });
        scored.into_iter().map(|(h, _)| h).collect()
    }

    let long_filler = (0..140)
        .map(|i| format!("termo_ruido_{i} telemetria_operacional_{}", i % 17))
        .collect::<Vec<_>>()
        .join(" ");

    let docs = vec![
        Document::new(
            "rel-pix",
            "Política de pagamentos Pix exige APROVAÇÃO HUMANA obrigatória acima do limiar operacional.",
        ),
        Document::new(
            "dist-long-pix",
            format!(
                "Política do sistema de dados registra pagamentos pagamentos pagamentos {long_filler} aprovação isolada sem contexto humana."
            ),
        ),
        Document::new(
            "rel-pqc",
            "Recibos AFiR utilizam assinatura pós-quântica ML-DSA-65 conforme FIPS 204 e raiz MMR.",
        ),
        Document::new(
            "dist-long-pqc",
            format!(
                "Política do sistema de dados descreve recibos recibos recibos {long_filler} assinatura genérica."
            ),
        ),
        Document::new("doc-empty", "   !!! --- ... "),
        Document::new("doc-repeat", "Pix PIX pix aprovação APROVAÇÃO"),
    ];

    let index = Bm25Index::new(docs, 1.2, 0.75).unwrap();

    // Contrato Bm25Index::doc_unique_term_count deve corresponder exatamente ao conjunto único de tokens.
    assert_eq!(index.doc_unique_term_count("doc-empty"), Some(0));
    assert_eq!(index.doc_unique_term_count("doc-repeat"), Some(2));
    assert_eq!(index.doc_unique_term_count("inexistente"), None);
    for doc in index.documents() {
        let expected_unique: BTreeSet<String> = tokenize(&doc.text).into_iter().collect();
        assert_eq!(
            index.doc_unique_term_count(&doc.id),
            Some(expected_unique.len()),
            "doc_unique_term_count divergiu para '{}'",
            doc.id
        );
    }

    let reranker = CalibratedScoreReranker::default();
    let hits = vec![
        Hit {
            id: "dist-long-pix".into(),
            score: 0.032,
        },
        Hit {
            id: "dist-long-pqc".into(),
            score: 0.030,
        },
        Hit {
            id: "rel-pix".into(),
            score: 0.016,
        },
        Hit {
            id: "rel-pqc".into(),
            score: 0.015,
        },
        Hit {
            id: "doc-empty".into(),
            score: 0.010,
        },
        Hit {
            id: "doc-repeat".into(),
            score: 0.020,
        },
    ];

    let queries = [
        "política pagamentos pix aprovação humana",
        "recibos afir assinatura pós-quântica ml-dsa-65",
        "pix pix aprovação",
        "aprovação",
        "",
        "!!!",
    ];

    for query in queries {
        let expected = reference_rerank(query, &hits, &index);
        let actual = reranker.rerank(query, hits.clone(), &index).unwrap();
        assert_eq!(actual.len(), expected.len());
        for (got, want) in actual.iter().zip(expected.iter()) {
            assert_eq!(
                got.id, want.id,
                "ordem divergiu para query='{query}': got={actual:?} want={expected:?}"
            );
            assert_eq!(
                got.score.to_bits(),
                want.score.to_bits(),
                "score divergiu para doc='{}' query='{query}': got={} want={}",
                got.id,
                got.score,
                want.score
            );
        }
    }
}

#[test]
fn rrf_tie_breaking_and_truncation_parity_with_reference() {
    use std::collections::{BTreeMap, BTreeSet};

    fn reference_rrf(
        lexical: Result<Vec<String>, String>,
        dense: Result<Vec<String>, String>,
        rank_constant: u32,
        k: usize,
    ) -> Result<Vec<Hit>, String> {
        if lexical.is_err() && dense.is_err() {
            return Err("both retrieval rankers failed".into());
        }
        let mut scores = BTreeMap::<String, f64>::new();
        let mut first_rank = BTreeMap::<String, usize>::new();
        for ranking in [lexical, dense].into_iter().flatten() {
            let mut seen = BTreeSet::new();
            for id in ranking {
                if seen.insert(id.clone()) {
                    let rank = seen.len();
                    *scores.entry(id.clone()).or_default() +=
                        1.0 / (f64::from(rank_constant) + rank as f64);
                    first_rank
                        .entry(id)
                        .and_modify(|r| *r = (*r).min(rank))
                        .or_insert(rank);
                }
            }
        }
        let mut hits: Vec<_> = scores
            .into_iter()
            .map(|(id, score)| Hit { id, score })
            .collect();
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| first_rank[&a.id].cmp(&first_rank[&b.id]))
                .then_with(|| a.id.cmp(&b.id))
        });
        hits.truncate(k);
        Ok(hits)
    }

    // Fail-closed: falha total dos dois rankers deve retornar erro mesmo quando k == 0.
    assert!(reciprocal_rank_fusion(Err("lex".into()), Err("dense".into()), 60, 0).is_err());

    // Empate exato de score (0.5 == 1/2 == 1/4 + 1/4 com rank_constant = 0) resolvido por menor rank:
    // "z_rank2" (rank 2 apenas no léxico, score 0.5) deve vencer "a_rank4" (rank 4 nos dois, score 0.5),
    // mesmo com "a_rank4" < "z_rank2" em ordem lexicográfica.
    let lex_tie = ids(&[
        "top_lex", "z_rank2", "z_rank2", // duplicado ignorado sem deslocar rank dos seguintes
        "mid_lex", "a_rank4",
    ]);
    let dense_tie = ids(&["top_dense", "d2", "d3", "a_rank4", "a_rank4"]);
    let tied_hits = reciprocal_rank_fusion(Ok(lex_tie.clone()), Ok(dense_tie.clone()), 0, 10)
        .expect("RRF com empate exato deve suceder");
    let pos_z = tied_hits.iter().position(|h| h.id == "z_rank2").unwrap();
    let pos_a = tied_hits.iter().position(|h| h.id == "a_rank4").unwrap();
    assert_eq!(
        tied_hits[pos_z].score.to_bits(),
        tied_hits[pos_a].score.to_bits()
    );
    assert!(
        pos_z < pos_a,
        "z_rank2 (min_rank=2) deve preceder a_rank4 (min_rank=4): {tied_hits:?}"
    );

    // Empate de score e min_rank resolvido por ID lexicográfico crescente:
    // "top_dense" e "top_lex" têm ambos score 1.0 e min_rank 1; "top_dense" < "top_lex".
    assert_eq!(tied_hits[0].id, "top_dense");
    assert_eq!(tied_hits[1].id, "top_lex");

    // Matriz de cenários exercitando duplicatas, falhas parciais, vazios e cortes k em torno de empates.
    type RrfRanking = Result<Vec<String>, String>;
    let scenarios: Vec<(RrfRanking, RrfRanking, u32)> = vec![
        (Ok(lex_tie), Ok(dense_tie), 0),
        (
            Ok(ids(&["d5", "d1", "d1", "d3", "d2", "d4"])),
            Ok(ids(&["d4", "d2", "d6", "d1", "d6"])),
            60,
        ),
        (
            Ok(ids(&["b", "a", "c", "b"])),
            Ok(ids(&["c", "b", "a", "a"])),
            10,
        ),
        (
            Ok(ids(&["z", "a", "m", "a"])),
            Err("dense offline".into()),
            60,
        ),
        (
            Err("lex offline".into()),
            Ok(ids(&["z", "a", "m", "m"])),
            60,
        ),
        (Ok(vec![]), Ok(vec![]), 60),
    ];

    for (lex, dense, rank_constant) in scenarios {
        for k in [0, 1, 2, 3, 4, 5, 6, 10] {
            let expected = reference_rrf(lex.clone(), dense.clone(), rank_constant, k).unwrap();
            let actual =
                reciprocal_rank_fusion(lex.clone(), dense.clone(), rank_constant, k).unwrap();
            assert_eq!(
                actual.len(),
                expected.len(),
                "tamanho divergiu para k={k}, rank_constant={rank_constant}"
            );
            for (got, want) in actual.iter().zip(expected.iter()) {
                assert_eq!(
                    got.id, want.id,
                    "ordem divergiu para k={k}, rank_constant={rank_constant}: got={actual:?} want={expected:?}"
                );
                assert_eq!(
                    got.score.to_bits(),
                    want.score.to_bits(),
                    "score divergiu para id='{}' k={k}: got={} want={}",
                    got.id,
                    got.score,
                    want.score
                );
            }
        }
    }
}

#[test]
fn overlap_reranker_streaming_parity_with_reference() {
    use std::collections::BTreeSet;

    fn reference_overlap_rerank(
        query: &str,
        hits: Vec<Hit>,
        index: &Bm25Index,
    ) -> Result<Vec<Hit>, String> {
        let terms: BTreeSet<_> = tokenize(query).into_iter().collect();
        let mut scored = Vec::with_capacity(hits.len());
        for hit in hits {
            let document = index
                .document(&hit.id)
                .ok_or("reranker received unknown document")?;
            let tokens: BTreeSet<_> = tokenize(&document.text).into_iter().collect();
            let overlap = terms.intersection(&tokens).count();
            scored.push((hit, overlap));
        }
        scored.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        Ok(scored.into_iter().map(|(hit, _)| hit).collect())
    }

    let long_tail = "ruido ".repeat(300);
    let docs = vec![
        Document::new("doc-ascii", "pagamento pix aprovacao humana_42 concluida"),
        Document::new(
            "doc-accent",
            format!("APROVAÇÃO de EXPORTAÇÃO com ÊXITO imediato {long_tail}"),
        ),
        Document::new(
            "doc-tie-a",
            "Pagamento PIX aprovado sem termo adicional de auditoria",
        ),
        Document::new(
            "doc-tie-b",
            "PIX pagamento repetido pix PIX pagamento com baixa densidade",
        ),
        Document::new("doc-unicode", "Rota ΟΔΟΣ e identificador İndice especial"),
        Document::new("doc-empty", "   !!! --- ___ "),
    ];
    let index = Bm25Index::new(docs, 1.2, 0.75).unwrap();

    let hits = vec![
        Hit {
            id: "doc-empty".into(),
            score: 0.050,
        },
        Hit {
            id: "doc-tie-b".into(),
            score: 0.045,
        },
        Hit {
            id: "doc-tie-a".into(),
            score: 0.040,
        },
        Hit {
            id: "doc-unicode".into(),
            score: 0.035,
        },
        Hit {
            id: "doc-ascii".into(),
            score: 0.030,
        },
        Hit {
            id: "doc-accent".into(),
            score: 0.025,
        },
    ];

    let queries = [
        "pagamento pix",
        "PIX pix PAGAMENTO",
        "APROVAÇÃO exportação êxito",
        "humana 42",
        "οδος i\u{307}ndice",
        "ΟΔΟΣ İndice",
        "inexistente",
        "",
        "!!! ---",
    ];

    for query in queries {
        let expected = reference_overlap_rerank(query, hits.clone(), &index).unwrap();
        let actual = OverlapReranker.rerank(query, hits.clone(), &index).unwrap();
        assert_eq!(actual.len(), expected.len());
        for (got, want) in actual.iter().zip(expected.iter()) {
            assert_eq!(
                got.id, want.id,
                "ordem divergiu para query='{query}': got={actual:?} want={expected:?}"
            );
            assert_eq!(
                got.score.to_bits(),
                want.score.to_bits(),
                "score RRF deve permanecer intacto para doc='{}' query='{query}'",
                got.id
            );
        }
    }

    // Lista vazia de hits deve retornar Ok(vec![]).
    assert!(OverlapReranker
        .rerank("pagamento", Vec::new(), &index)
        .unwrap()
        .is_empty());

    // Fail-closed: mesmo com consulta vazia, documento ausente do snapshot deve falhar.
    assert!(OverlapReranker
        .rerank(
            "",
            vec![Hit {
                id: "desconhecido".into(),
                score: 0.01,
            }],
            &index,
        )
        .is_err());
}

#[test]
fn rrf_deterministic_tie_break_dedup_and_top_k_truncation() {
    // 1. Empate exato de score (0.5) com first_rank diferente (rank_constant = 0):
    // - "z_first" aparece em rank 2 apenas no lexical -> score = 1/2 = 0.5, first_rank = 2.
    // - "a_second" aparece em rank 4 no lexical e rank 4 no dense -> score = 1/4 + 1/4 = 0.5, first_rank = 4.
    // Mesmo sendo lexicograficamente maior, "z_first" deve vencer "a_second" por first_rank ASC.
    let lexical = Ok(ids(&["top", "z_first", "mid1", "a_second"]));
    let dense = Ok(ids(&["top", "mid2", "mid3", "a_second"]));
    let hits = reciprocal_rank_fusion(lexical, dense, 0, 10).unwrap();
    let pos_z = hits.iter().position(|h| h.id == "z_first").unwrap();
    let pos_a = hits.iter().position(|h| h.id == "a_second").unwrap();
    assert!(
        pos_z < pos_a,
        "empate de score deve priorizar first_rank ASC antes do ID lexicográfico: {hits:?}"
    );
    assert_eq!(hits[pos_z].score.to_bits(), hits[pos_a].score.to_bits());

    // 2. Empate de score + empate de first_rank resolvido por ID lexicográfico ASC,
    // com duplicatas repetidas no mesmo ranking (rank 1-based avança só em IDs únicos).
    let lexical_dup = Ok(ids(&["d", "d", "b", "b", "c", "a"]));
    let dense_dup = Ok(ids(&["a", "a", "c", "b", "d", "d"]));
    // Ranks únicos em lexical: d=1, b=2, c=3, a=4.
    // Ranks únicos em dense:   a=1, c=2, b=3, d=4.
    // Pares com mesmo score e mesmo first_rank:
    // - "a" e "d": score = 1/61 + 1/64, first_rank = 1 -> "a" < "d".
    // - "b" e "c": score = 1/62 + 1/63, first_rank = 2 -> "b" < "c".
    let full = reciprocal_rank_fusion(lexical_dup.clone(), dense_dup.clone(), 60, 10).unwrap();
    let full_ids: Vec<&str> = full.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(full_ids, vec!["a", "d", "b", "c"]);
    assert!((full[0].score - (1.0 / 61.0 + 1.0 / 64.0)).abs() < 1e-12);
    assert!((full[2].score - (1.0 / 62.0 + 1.0 / 63.0)).abs() < 1e-12);

    // 3. Truncamento top-k exato (k = 0, 1, 2, 3, 4, 10) preservando prefixo determinístico.
    for k in [0usize, 1, 2, 3, 4, 10] {
        let truncated =
            reciprocal_rank_fusion(lexical_dup.clone(), dense_dup.clone(), 60, k).unwrap();
        let expected_len = k.min(full.len());
        assert_eq!(truncated.len(), expected_len);
        for (got, want) in truncated.iter().zip(full.iter().take(expected_len)) {
            assert_eq!(got.id, want.id);
            assert_eq!(got.score.to_bits(), want.score.to_bits());
        }
    }

    // 4. Fail-closed: falha total dos dois rankers continua retornando erro mesmo com k = 0.
    assert!(reciprocal_rank_fusion(Err("lex".into()), Err("den".into()), 60, 0).is_err());
}

#[test]
fn overlap_reranker_mixed_case_unicode_early_exit_and_tie_stability() {
    use std::collections::BTreeSet;

    // Constrói documento longo onde todos os termos da consulta aparecem no início
    // para exercitar o caminho de early exit sem divergir da contagem completa.
    let long_tail = "ruido ".repeat(512);
    let early_exit_text = format!("APROVAÇÃO humana_42! Pagamento {long_tail} fim");

    let docs = vec![
        Document::new("doc-zero", "texto sem correspondência relevante"),
        Document::new("doc-one-a", "EXPORTAÇÃO de relatório mensal"),
        Document::new("doc-one-b", "exportação e auditoria operacional"),
        Document::new("doc-two-unicode", "Pagamento exige Aprovação formal"),
        Document::new("doc-all-early", early_exit_text),
        Document::new("doc-empty", ""),
    ];
    let index = Bm25Index::new(docs, 1.2, 0.75).unwrap();

    let hits = vec![
        Hit {
            id: "doc-zero".into(),
            score: 0.050,
        },
        Hit {
            id: "doc-one-a".into(),
            score: 0.040,
        },
        Hit {
            id: "doc-one-b".into(),
            score: 0.030,
        },
        Hit {
            id: "doc-two-unicode".into(),
            score: 0.020,
        },
        Hit {
            id: "doc-all-early".into(),
            score: 0.010,
        },
        Hit {
            id: "doc-empty".into(),
            score: 0.005,
        },
    ];

    let reference_overlap_rerank = |query: &str, input: &[Hit]| -> Vec<Hit> {
        let terms: BTreeSet<String> = tokenize(query).into_iter().collect();
        let mut scored: Vec<(Hit, usize)> = input
            .iter()
            .cloned()
            .map(|hit| {
                let doc = index.document(&hit.id).unwrap();
                let tokens: BTreeSet<String> = tokenize(&doc.text).into_iter().collect();
                let overlap = terms.intersection(&tokens).count();
                (hit, overlap)
            })
            .collect();
        scored.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        scored.into_iter().map(|(hit, _)| hit).collect()
    };

    for query in [
        "PAGAMENTO aprovação HUMANA 42",
        "EXPORTAÇÃO exportação",
        "aprovação",
        "",
        "!!!",
    ] {
        let expected = reference_overlap_rerank(query, &hits);
        let actual = OverlapReranker.rerank(query, hits.clone(), &index).unwrap();
        assert_eq!(
            actual, expected,
            "OverlapReranker divergiu da referência para query='{query}'"
        );
    }

    // Estabilidade explícita em empate: doc-one-a deve preceder doc-one-b preservando scores RRF.
    let tied = OverlapReranker
        .rerank("EXPORTAÇÃO", hits.clone(), &index)
        .unwrap();
    assert_eq!(tied[0].id, "doc-one-a");
    assert_eq!(tied[1].id, "doc-one-b");
    assert_eq!(tied[0].score.to_bits(), 0.040_f64.to_bits());
    assert_eq!(tied[1].score.to_bits(), 0.030_f64.to_bits());

    // Fail-closed: mesmo com consulta vazia, documento desconhecido deve retornar erro.
    assert!(OverlapReranker
        .rerank(
            "",
            vec![Hit {
                id: "desconhecido".into(),
                score: 0.01,
            }],
            &index,
        )
        .is_err());
}
