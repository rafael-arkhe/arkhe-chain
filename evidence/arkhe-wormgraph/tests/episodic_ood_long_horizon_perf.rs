use arkhe_core::{evidence::EvidenceCommitter, Digest32};
use arkhe_wormgraph::{
    episodic::{
        BoundedEpisodeWindowConfig, EpisodicReceiptIndex, EpisodicReceiptMetadata,
        EpisodicReceiptQuery, EpisodicReceiptReader, OnChainAnchorRef,
        PaginatedEpisodicReceiptReader,
    },
    WormGraph,
};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

fn digest_for(tag: &[u8], idx: u64) -> Digest32 {
    Digest32::blake3(tag, &idx.to_le_bytes())
}

#[tokio::test]
async fn stays_within_latency_and_memory_cap_on_long_ood_horizon() {
    let graph = Arc::new(WormGraph::new());
    let config = BoundedEpisodeWindowConfig::new(512, 256 * 1024, 32)
        .expect("configuração válida da janela limitada");
    let index = EpisodicReceiptIndex::with_window_config(Arc::clone(&graph), config)
        .expect("índice episódico com janela limitada");

    // Envelope raiz que atua como pai causal para os episódios OOD alvo.
    let root_env = WormGraph::build_canonical_envelope(
        "OodHorizonRoot",
        digest_for(b"ood:root:subject\0", 0),
        digest_for(b"ood:root:payload\0", 0),
        None,
        vec![],
    );
    let root_hash = graph
        .append_verified(root_env)
        .await
        .expect("admitir raiz causal");

    // Horizonte longo OOD (10.000 episódios >> max_entries=512) com alta cardinalidade de goals.
    const TOTAL_EPISODES: u64 = 10_000;
    const TARGET_GOAL: &str = "OOD_RECOVERY_CONTAINMENT";
    const TARGET_ANCHOR_STATE: &str = "DRIFT_HOLD";

    let mut first_hash = None;
    let mut target_anchored_hashes = Vec::new();
    let mut target_all_hashes = Vec::new();

    for step in 1..=TOTAL_EPISODES {
        let is_target = step > TOTAL_EPISODES - 400 && step % 5 == 0;
        let parents = if is_target { vec![root_hash] } else { vec![] };
        let env = WormGraph::build_canonical_envelope(
            "ActionGateReceipt",
            digest_for(b"ood:subject\0", step),
            digest_for(b"ood:payload\0", step),
            None,
            parents,
        );
        let metadata = if is_target {
            EpisodicReceiptMetadata {
                goal: Some(TARGET_GOAL.to_string()),
                anchor_state: Some(TARGET_ANCHOR_STATE.to_string()),
                action: Some(format!("CONTAIN_STEP_{step}")),
                outcome: Some("HOLD_SAFE".to_string()),
                ..EpisodicReceiptMetadata::default()
            }
        } else {
            EpisodicReceiptMetadata {
                goal: Some(format!("OOD_GOAL_NOISE_{step}")),
                anchor_state: Some(format!("OOD_STATE_{}", step % 97)),
                action: Some("NOOP_PROBE".to_string()),
                outcome: Some("OBSERVED".to_string()),
                ..EpisodicReceiptMetadata::default()
            }
        };

        let hash = index
            .append_and_index(env, metadata)
            .await
            .expect("indexar episódio no horizonte OOD");
        if first_hash.is_none() {
            first_hash = Some(hash);
        }

        if is_target {
            target_all_hashes.push(hash);
            // Ancora on-chain metade dos episódios OOD alvo dentro da janela ativa.
            if step % 10 == 0 {
                let mmr_root = graph.mmr_root().await;
                let mmr_leaf_count = graph.mmr_len().await as u64;
                let proof = graph
                    .generate_inclusion_proof(hash)
                    .await
                    .expect("gerar prova de inclusão MMR");
                graph
                    .mark_onchain_anchored(
                        hash,
                        OnChainAnchorRef {
                            mmr_leaf_count,
                            mmr_root,
                            action_gate_receipt_hash: Some(digest_for(b"ood:gate\0", step)),
                            evm_tx_hash: format!("0x{:064x}", step),
                            evm_block_number: Some(1_000 + step),
                            inclusion_proof: Some(proof),
                        },
                    )
                    .await
                    .expect("ancorar recibo OOD alvo");
                target_anchored_hashes.push(hash);
            }
        }
    }

    // 1. Garantia de teto explícito de memória e capacidade da janela sob horizonte longo OOD.
    let stats = index.window_stats().await;
    assert!(
        stats.len <= config.max_entries,
        "janela excedeu max_entries: len={} > {}",
        stats.len,
        config.max_entries
    );
    assert!(
        stats.estimated_memory_bytes <= config.max_memory_bytes,
        "janela excedeu max_memory_bytes: bytes={} > {}",
        stats.estimated_memory_bytes,
        config.max_memory_bytes
    );
    assert!(
        stats.evicted_entries >= TOTAL_EPISODES - config.max_entries as u64,
        "evicções insuficientes para horizonte de {TOTAL_EPISODES} episódios: evicted={}",
        stats.evicted_entries
    );

    // Episódio mais antigo foi evictado; episódio alvo mais recente permanece acessível.
    assert!(
        index
            .get_metadata(first_hash.expect("primeiro hash"))
            .await
            .is_none(),
        "episódio antigo fora da janela deve ser evictado"
    );
    let newest_target = *target_all_hashes.last().expect("último alvo");
    assert!(
        index.get_metadata(newest_target).await.is_some(),
        "episódio recente na janela deve permanecer indexado"
    );

    // 2. Clamping de página e paginação determinística por cursor sem duplicatas.
    let oversized_query = EpisodicReceiptQuery {
        goal: Some(TARGET_GOAL.to_string()),
        anchor_state: Some(TARGET_ANCHOR_STATE.to_string()),
        causal_parent: Some(root_hash),
        require_onchain_finality: false,
        limit: 10_000, // Acima de max_page_size=32: deve sofrer clamp determinístico.
    };
    let clamped_page = index
        .query_receipts_page(&oversized_query, None)
        .await
        .expect("consulta paginada com clamp");
    assert_eq!(clamped_page.page_size, config.max_page_size);
    assert_eq!(clamped_page.items.len(), config.max_page_size);
    assert!(clamped_page.next_cursor.is_some());
    assert!(
        clamped_page.scanned_entries <= config.max_entries,
        "varredura excedeu teto da janela: scanned={}",
        clamped_page.scanned_entries
    );

    // Percorre todas as páginas de recibos ancorados on-chain (fail-closed) com limit=12.
    let strict_query = EpisodicReceiptQuery {
        goal: Some(TARGET_GOAL.to_string()),
        anchor_state: Some(TARGET_ANCHOR_STATE.to_string()),
        causal_parent: Some(root_hash),
        require_onchain_finality: true,
        limit: 12,
    };
    let mut cursor = None;
    let mut collected = Vec::new();
    let mut seen = HashSet::new();
    let mut pages_walked = 0usize;
    loop {
        let page = index
            .query_receipts_page(&strict_query, cursor)
            .await
            .expect("consulta paginada estrita");
        assert!(page.items.len() <= 12);
        assert!(
            page.scanned_entries <= config.max_entries,
            "página varreu mais entradas do que a janela permite: {}",
            page.scanned_entries
        );
        for rec in &page.items {
            assert!(rec.is_onchain_finalized());
            assert!(
                seen.insert(rec.record_hash.clone()),
                "duplicata detectada na paginação: {}",
                rec.record_hash
            );
            collected.push(rec.record_hash.clone());
        }
        pages_walked += 1;
        assert!(pages_walked <= 16, "paginação não convergiu");
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    let expected_anchored: Vec<String> = target_anchored_hashes
        .iter()
        .rev()
        .map(Digest32::to_hex)
        .collect();
    assert_eq!(
        collected, expected_anchored,
        "paginação estrita deve retornar todos os recibos ancorados da janela em ordem decrescente"
    );

    // 3. Compatibilidade com `EpisodicReceiptReader::query_receipts` e orçamento de latência p95.
    let mut latencies_us = Vec::with_capacity(50);
    for _ in 0..50 {
        let started = Instant::now();
        let receipts = index
            .query_receipts(&strict_query)
            .await
            .expect("leitura episódica via trait padrão");
        latencies_us.push(started.elapsed().as_micros());
        assert_eq!(receipts.len(), 12);
        assert_eq!(receipts[0].record_hash, expected_anchored[0]);
    }
    latencies_us.sort_unstable();
    let p95_us = latencies_us[(latencies_us.len() * 95) / 100];
    // Com índice secundário e janela limitada, a latência p95 fica em sub-milissegundo;
    // definimos 25 ms (25.000 us) como teto generoso para debug CI sem flakiness, mas
    // inviável para varredura linear sobre horizontes longos OOD.
    assert!(
        p95_us < 25_000,
        "latência p95 excedeu o envelope operacional no horizonte OOD: p95={}us",
        p95_us
    );
}

fn build_signed_alert_export(
    cycles: usize,
    key: &ed25519_dalek::SigningKey,
) -> Vec<arkhe_wormgraph::detection::SignedObservation> {
    use arkhe_wormgraph::detection::{Observation, SignedObservation};

    let mut events = Vec::with_capacity(cycles * 5);
    let mut seq = 1u64;
    let mut ts = 1_000u64;

    for cycle in 0..cycles {
        let subject = format!("synthetic:subject-{cycle}");
        let mut parents = Vec::with_capacity(4);
        for kind in [
            "login_failure",
            "login_failure",
            "login_failure",
            "login_success",
        ] {
            let ev = SignedObservation::sign(
                Observation {
                    sequence: seq,
                    subject: subject.clone(),
                    timestamp: ts,
                    kind: kind.into(),
                    parents: vec![],
                },
                key,
            );
            parents.push(ev.hash());
            events.push(ev);
            seq += 1;
            ts += 10;
        }
        let alert = SignedObservation::sign(
            Observation {
                sequence: seq,
                subject,
                timestamp: ts - 10,
                kind: "alert.bruteforce_success.v1".into(),
                parents,
            },
            key,
        );
        events.push(alert);
        seq += 1;
        ts += 10;
    }
    events
}

#[tokio::test]
async fn detection_verify_export_linear_time_with_indexed_parents() {
    use arkhe_wormgraph::detection::{
        checkpoint, verify_export, DetectionTrail, SignedObservation,
    };
    use ed25519_dalek::SigningKey;

    let key = SigningKey::from_bytes(&[11u8; 32]);
    let public_key = key.verifying_key().to_bytes();

    // 1. Verifica admissão contínua via DetectionTrail + verificação offline.
    let small_events = build_signed_alert_export(20, &key);
    let mut trail = DetectionTrail::new(public_key).expect("inicializar DetectionTrail");
    for ev in &small_events {
        trail
            .admit(ev.clone())
            .await
            .expect("admitir observação assinada válida");
    }
    assert_eq!(trail.events().len(), small_events.len());

    // 2. Mede escalabilidade de verify_export entre N=100 (20 ciclos) e N=800 (160 ciclos, 8x).
    // Sob O(N²·P) com re-hash BLAKE3, 8x mais eventos exige ~64x mais tempo (>2s em debug);
    // sob indexação HashSet<Digest32> O(N+ΣP), o fator de escala permanece linear (~8x).
    let small_pin = checkpoint(&small_events);
    let small_start = Instant::now();
    verify_export(&small_events, public_key, small_pin)
        .expect("verify_export deve aprovar lote pequeno");
    let small_us = small_start.elapsed().as_micros().max(1);

    let large_events = build_signed_alert_export(160, &key);
    let large_pin = checkpoint(&large_events);
    let large_start = Instant::now();
    verify_export(&large_events, public_key, large_pin)
        .expect("verify_export deve aprovar lote grande");
    let large_us = large_start.elapsed().as_micros();

    let scale_ratio = large_us as f64 / small_us as f64;
    assert!(
        scale_ratio < 20.0 && large_us < 1_500_000,
        "verify_export degradou de forma superlinear (esperado O(N+ΣP) com HashSet<Digest32>): \
         small={}us (N={}), large={}us (N={}), ratio={:.2}x",
        small_us,
        small_events.len(),
        large_us,
        large_events.len(),
        scale_ratio
    );

    // 3. Fail-closed: pai causal ausente no índice deve ser rejeitado mesmo com assinatura válida.
    let mut tampered = small_events.clone();
    let alert_idx = 4;
    tampered[alert_idx].observation.parents[0] = digest_for(b"missing:parent\0", 999);
    tampered[alert_idx] = SignedObservation::sign(tampered[alert_idx].observation.clone(), &key);
    let err = verify_export(&tampered, public_key, checkpoint(&tampered))
        .expect_err("verify_export deve rejeitar pai causal ausente");
    assert!(
        err.contains("duplicate or missing causal parent"),
        "mensagem de erro inesperada para pai ausente: {err}"
    );
}
