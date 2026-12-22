use arkhe_governance::compliance_card::{
    ComplianceCardError, ComplianceCardInput, ComplianceModelCard, RegulatoryControlStatus,
    COMPLIANCE_CARD_SCHEMA_VERSION,
};

fn valid_input() -> ComplianceCardInput {
    ComplianceCardInput {
        workload_id: Some("spiffe://arkhe.local/ns/prod/sa/agi-n1-copilot".to_string()),
        model_version: Some("arkhe-n1-2026.12.22@sha256:abcdef0123456789".to_string()),
        red_team_evaluation: Some("redteam-report-v4:sha256:99887766554433221100".to_string()),
        lgpd_scope: Some(
            "consent_scope=atendimento-v2;base_legal=art7-I;pii_sanitized=true".to_string(),
        ),
        generated_at_utc: "2026-12-22T12:00:00Z".to_string(),
        eu_ai_act_risk_tier: Some("limited-risk".to_string()),
        nist_ai_rmf_profile: Some("nist-ai-rmf-1.0:govern-map-measure-manage".to_string()),
        decree_13135_human_oversight: Some("human-oversight-policy-v1:dual-control".to_string()),
        additional_controls: vec![
            RegulatoryControlStatus {
                framework: "NIST AI RMF".to_string(),
                control_id: "NIST-AI-RMF-MANAGE-4.1".to_string(),
                status: "attested".to_string(),
                evidence_ref: "incident-runbook:v3".to_string(),
                notes: "Monitoramento contínuo e rollback determinístico ativos.".to_string(),
            },
            RegulatoryControlStatus {
                framework: "EU AI Act".to_string(),
                control_id: "EU-AI-ACT-ART-50".to_string(),
                status: "attested".to_string(),
                evidence_ref: "transparency-notice:v2".to_string(),
                notes: "Divulgação explícita de interação assistida por IA.".to_string(),
            },
        ],
    }
}

#[test]
fn generates_deterministic_model_card_and_fails_closed_on_missing_evidence() {
    let input_a = valid_input();
    let mut input_b = valid_input();
    input_b.additional_controls.reverse();

    let card_a = ComplianceModelCard::generate(&input_a)
        .expect("entrada completa deve gerar ComplianceModelCard determinístico");
    let card_b = ComplianceModelCard::generate(&input_b)
        .expect("permutação de controles adicionais deve produzir saída idêntica");

    assert_eq!(card_a.schema_version, COMPLIANCE_CARD_SCHEMA_VERSION);
    assert_eq!(card_a.canonical_json, card_b.canonical_json);
    assert_eq!(card_a.markdown, card_b.markdown);
    assert_eq!(card_a.sha256_digest, card_b.sha256_digest);
    assert_eq!(card_a.controls, card_b.controls);
    assert_eq!(card_a.sha256_digest.len(), 64);
    assert!(card_a.verify_digest());

    let expected_digest = hex::encode(arkhe_verify_core::hash::sha256(
        card_a.canonical_json.as_bytes(),
    ));
    assert_eq!(card_a.sha256_digest, expected_digest);

    let parsed: serde_json::Value =
        serde_json::from_str(&card_a.canonical_json).expect("canonical_json deve ser JSON válido");
    assert_eq!(
        parsed["workload_id"].as_str(),
        Some("spiffe://arkhe.local/ns/prod/sa/agi-n1-copilot")
    );
    assert_eq!(
        parsed["model_version"].as_str(),
        Some("arkhe-n1-2026.12.22@sha256:abcdef0123456789")
    );

    for framework in ["EU AI Act", "NIST AI RMF", "LGPD", "Decreto 13.135/2026"] {
        assert!(
            card_a.frameworks.iter().any(|f| f == framework),
            "marco regulatório ausente em frameworks: {framework}"
        );
        assert!(
            card_a.controls.iter().any(|c| c.framework == framework),
            "nenhum controle gerado para o marco regulatório: {framework}"
        );
        assert!(
            card_a.markdown.contains(framework),
            "Markdown deve mencionar o marco regulatório: {framework}"
        );
    }
    assert!(card_a.markdown.contains(&card_a.sha256_digest));

    // Fail-closed: ausência ou valor em branco para cada evidência obrigatória.
    let mut missing_workload = valid_input();
    missing_workload.workload_id = None;
    assert_eq!(
        ComplianceModelCard::generate(&missing_workload),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "workload_id".to_string()
        })
    );

    let mut blank_workload = valid_input();
    blank_workload.workload_id = Some("   \t ".to_string());
    assert_eq!(
        ComplianceModelCard::generate(&blank_workload),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "workload_id".to_string()
        })
    );

    let mut missing_model_version = valid_input();
    missing_model_version.model_version = None;
    assert_eq!(
        ComplianceModelCard::generate(&missing_model_version),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "model_version".to_string()
        })
    );

    let mut missing_red_team = valid_input();
    missing_red_team.red_team_evaluation = Some("".to_string());
    assert_eq!(
        ComplianceModelCard::generate(&missing_red_team),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "red_team_evaluation".to_string()
        })
    );

    let mut missing_lgpd = valid_input();
    missing_lgpd.lgpd_scope = None;
    assert_eq!(
        ComplianceModelCard::generate(&missing_lgpd),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "lgpd_scope".to_string()
        })
    );
}

#[test]
fn digest_verification_detects_tampering() {
    let mut card = ComplianceModelCard::generate(&valid_input()).unwrap();
    assert!(card.verify_digest());

    card.canonical_json.push(' ');
    assert!(
        !card.verify_digest(),
        "qualquer adulteração em canonical_json deve invalidar verify_digest"
    );
}

#[test]
fn optional_regulatory_evidence_defaults_to_pending_review_without_false_attestation() {
    let mut input = valid_input();
    input.eu_ai_act_risk_tier = None;
    input.nist_ai_rmf_profile = None;
    input.decree_13135_human_oversight = None;
    input.additional_controls.clear();

    let card = ComplianceModelCard::generate(&input).unwrap();
    let decree_control = card
        .controls
        .iter()
        .find(|c| c.framework == "Decreto 13.135/2026")
        .expect("controle do Decreto 13.135/2026 deve constar no cartão");
    assert_eq!(decree_control.status, "pending_review");
}
