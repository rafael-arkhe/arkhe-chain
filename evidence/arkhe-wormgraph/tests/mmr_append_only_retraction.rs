use arkhe_wormgraph::akg_mmr::{
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_checked, Digest32, MmrWormGraph, RetractionError, RetractionEvent,
    WorkloadAttestationKind, WorkloadIdentity, WorkloadIdentityError,
};

fn test_workload(tag: &str) -> WorkloadIdentity {
    WorkloadIdentity::new(
        format!("spiffe://arkhe.local/ns/mmr/sa/{tag}"),
        Digest32::blake3(b"TEST:MMR:RETRACTION:BIN", tag.as_bytes()),
        Some(Digest32::blake3(
            b"TEST:MMR:RETRACTION:MODEL",
            tag.as_bytes(),
        )),
        WorkloadAttestationKind::Tee,
        Digest32::blake3(b"TEST:MMR:RETRACTION:QUOTE", tag.as_bytes()),
    )
    .expect("workload identity válida")
}

#[test]
fn rejects_retroactive_leaf_mutation_and_chains_retraction_event() {
    let mut wg = MmrWormGraph::new();

    let h0 = wg
        .append(test_workload("w0"), b"evidencia-inicial-0".to_vec(), 1_000)
        .expect("append 0");
    let h1 = wg
        .append(test_workload("w1"), b"evidencia-alvo-1".to_vec(), 2_000)
        .expect("append 1");
    let h2 = wg
        .append(
            test_workload("w2"),
            b"evidencia-intermediaria-2".to_vec(),
            3_000,
        )
        .expect("append 2");

    let root_before = wg.root();
    let size_before = wg.len();
    assert_eq!(size_before, 3);
    assert!(wg.verify_chain().is_ok());

    // Captura snapshot somente leitura de todas as folhas históricas antes da retratação (OD-23).
    let nodes_before = wg.nodes().to_vec();
    let original_node_1 = wg.nodes()[1].clone();
    let proof_h1_before = wg
        .generate_proof(1)
        .expect("prova de inclusão original da folha 1");
    assert!(verify_inclusion_proof(&h1, &proof_h1_before, &root_before));

    // Mutação retroativa da folha 1 deve ser rejeitada pelas provas criptográficas AKG-MMR-v2.
    let forged_leaf_1 = MmrWormGraph::compute_hash(
        original_node_1.parent_hash,
        &original_node_1.workload_identity,
        b"evidencia-alvo-1-mutada-retroativamente",
        original_node_1.timestamp,
    );
    assert_ne!(forged_leaf_1, h1);
    assert!(
        !verify_inclusion_proof(&forged_leaf_1, &proof_h1_before, &root_before),
        "folha mutada retroativamente não pode verificar contra a raiz histórica"
    );
    assert!(
        verify_inclusion_proof_checked(&forged_leaf_1, &proof_h1_before, &root_before).is_err()
    );

    // Entradas inválidas ou retroativas em append_retraction devem falhar em modo fail-closed
    // sem alterar folhas históricas, tamanho ou raiz MMR.
    let invalid_workload = WorkloadIdentity {
        workload_id: String::new(),
        binary_digest: Digest32::blake3(b"TEST:MMR:RETRACTION:BIN", b"invalid"),
        model_digest: None,
        attestation_kind: WorkloadAttestationKind::Tee,
        attestation_quote_digest: Digest32::blake3(b"TEST:MMR:RETRACTION:QUOTE", b"invalid"),
    };
    assert_eq!(
        wg.append_retraction(invalid_workload, h1, "workload invalida", 4_000),
        Err(RetractionError::InvalidWorkloadIdentity(
            WorkloadIdentityError::EmptyWorkloadId
        ))
    );
    assert_eq!(
        wg.append_retraction(test_workload("retract"), [0u8; 32], "hash zerado", 4_000),
        Err(RetractionError::ZeroTargetHash)
    );
    assert_eq!(
        wg.append_retraction(
            test_workload("retract"),
            [0xEE; 32],
            "alvo inexistente",
            4_000
        ),
        Err(RetractionError::TargetNotFound([0xEE; 32]))
    );
    assert_eq!(
        wg.append_retraction(test_workload("retract"), h1, "   ", 4_000),
        Err(RetractionError::EmptyReason)
    );
    assert_eq!(
        wg.append_retraction(test_workload("retract"), h1, "timestamp retroativo", 1_999),
        Err(RetractionError::RetroactiveTimestamp {
            target_timestamp: 2_000,
            retraction_timestamp: 1_999,
        })
    );
    assert_eq!(wg.len(), size_before);
    assert_eq!(wg.root(), root_before);
    assert!(wg.retractions().is_empty());
    assert!(!wg.is_retracted(&h1));

    // Anexa RetractionEvent estritamente append-only encadeado ao topo atual (`h2`).
    let reason = "retratacao auditavel: substitui evidencia-alvo-1 sem mutacao retroativa";
    let retraction: RetractionEvent = wg
        .append_retraction(test_workload("retract"), h1, reason, 4_000)
        .expect("append_retraction válido deve encadear RetractionEvent");

    assert_eq!(retraction.target_record_hash, h1);
    assert_eq!(retraction.target_leaf_index, 1);
    assert_eq!(retraction.retraction_leaf_index, 3);
    assert_eq!(retraction.parent_hash, h2);
    assert_eq!(retraction.reason, reason);
    assert_eq!(retraction.timestamp, 4_000);
    assert_eq!(wg.len(), size_before + 1);
    assert_eq!(wg.nodes().len(), size_before + 1);

    // Prefixo completo de folhas históricas permanece 100% imutável bit-a-bit no grafo (OD-23).
    assert_eq!(&wg.nodes()[..size_before], nodes_before.as_slice());
    assert_eq!(wg.nodes()[1], original_node_1);
    assert_eq!(wg.nodes()[1].record_hash, h1);
    assert_eq!(wg.nodes()[1].payload, b"evidencia-alvo-1");

    // Nova folha 3 contém o payload canônico da retratação encadeado a `h2`.
    let expected_payload = MmrWormGraph::encode_retraction_payload(h1, reason, 4_000);
    assert_eq!(wg.nodes()[3].record_hash, retraction.record_hash);
    assert_eq!(wg.nodes()[3].parent_hash, Some(h2));
    assert_eq!(wg.nodes()[3].payload, expected_payload);
    assert_eq!(wg.retractions(), std::slice::from_ref(&retraction));
    assert!(wg.is_retracted(&h1));
    assert!(!wg.is_retracted(&h0));
    assert!(wg.verify_chain().is_ok());

    let root_after_retraction = wg.root();
    assert_ne!(root_after_retraction, root_before);

    // Provas de inclusão continuam válidas contra a nova raiz tanto para a folha original
    // quanto para o RetractionEvent, enquanto a folha forjada continua rejeitada.
    let proof_h1_after = wg
        .generate_proof(1)
        .expect("prova de inclusão da folha original após retratação");
    verify_inclusion_proof_checked(&h1, &proof_h1_after, &root_after_retraction)
        .expect("folha histórica original deve continuar provável após retratação");
    assert!(!verify_inclusion_proof(
        &forged_leaf_1,
        &proof_h1_after,
        &root_after_retraction
    ));

    let proof_retraction = wg
        .generate_proof(retraction.retraction_leaf_index)
        .expect("prova de inclusão do RetractionEvent");
    verify_inclusion_proof_checked(
        &retraction.record_hash,
        &proof_retraction,
        &root_after_retraction,
    )
    .expect("RetractionEvent deve ser provável na nova raiz MMR");

    // Prova de consistência M-para-N (3 -> 4) garante extensão estritamente append-only.
    let consistency_3_to_4 = wg
        .generate_consistency_proof(size_before)
        .expect("prova de consistência M-para-N (3 -> 4)");
    assert!(verify_consistency_proof(
        &root_before,
        &root_after_retraction,
        &consistency_3_to_4
    ));
    verify_consistency_proof_checked(&root_before, &root_after_retraction, &consistency_3_to_4)
        .expect("prova de consistência verificada (3 -> 4)");

    // Raiz histórica adulterada (simulando mutação retroativa) falha na prova de consistência.
    let mut forged_old_root = root_before;
    forged_old_root[0] ^= 0xFF;
    assert!(!verify_consistency_proof(
        &forged_old_root,
        &root_after_retraction,
        &consistency_3_to_4
    ));

    // Evento subsequente encadeia após o RetractionEvent preservando consistência M-para-N (3 -> 5 e 4 -> 5).
    let h4 = wg
        .append(
            test_workload("w4"),
            b"evidencia-pos-retratacao-4".to_vec(),
            5_000,
        )
        .expect("append 4");
    assert_eq!(wg.nodes()[4].parent_hash, Some(retraction.record_hash));
    assert_eq!(wg.nodes()[4].record_hash, h4);
    assert!(wg.verify_chain().is_ok());

    let root_5 = wg.root();
    let consistency_3_to_5 = wg
        .generate_consistency_proof(3)
        .expect("prova de consistência M-para-N (3 -> 5)");
    let consistency_4_to_5 = wg
        .generate_consistency_proof(4)
        .expect("prova de consistência M-para-N (4 -> 5)");
    verify_consistency_proof_checked(&root_before, &root_5, &consistency_3_to_5)
        .expect("prova de consistência 3 -> 5 deve passar");
    verify_consistency_proof_checked(&root_after_retraction, &root_5, &consistency_4_to_5)
        .expect("prova de consistência 4 -> 5 deve passar");
}

#[test]
fn retraction_event_rejects_unknown_fields() {
    let valid = RetractionEvent {
        record_hash: [0x11; 32],
        target_record_hash: [0x22; 32],
        target_leaf_index: 1,
        retraction_leaf_index: 3,
        parent_hash: [0x33; 32],
        reason: "retratacao auditavel F0.1".to_string(),
        timestamp: 4_000,
    };

    let mut value = serde_json::to_value(&valid).expect("serialização de RetractionEvent");
    let decoded: RetractionEvent =
        serde_json::from_value(value.clone()).expect("JSON válido de RetractionEvent");
    assert_eq!(decoded, valid);

    value
        .as_object_mut()
        .expect("RetractionEvent deve serializar como objeto JSON")
        .insert(
            "injected_unknown_field".to_string(),
            serde_json::json!(true),
        );

    let err = serde_json::from_value::<RetractionEvent>(value)
        .expect_err("RetractionEvent deve rejeitar campo JSON desconhecido (F0.1)");
    assert!(
        err.to_string().contains("unknown field"),
        "erro inesperado para RetractionEvent: {err}"
    );
}
