use arkhe_governance::compliance_card::{
    ComplianceCardError, ComplianceCardInput, ComplianceModelCard, RegulatoryControlStatus,
    ResidualClaimHolder, ResidualClaimsRegistry, COMPLIANCE_CARD_SCHEMA_VERSION,
    POL_G3_TOTAL_CONTROL_SHARE_BPS,
};

fn valid_residual_claims() -> ResidualClaimsRegistry {
    ResidualClaimsRegistry::new(
        vec![
            ResidualClaimHolder {
                holder_id: "arkhe-foundation".to_string(),
                jurisdiction: "BR".to_string(),
                legal_basis: "estatuto-social-art-4".to_string(),
                control_share_bps: 6_000,
            },
            ResidualClaimHolder {
                holder_id: "public-research-trust".to_string(),
                jurisdiction: "EU".to_string(),
                legal_basis: "public-mandate-2026".to_string(),
                control_share_bps: 4_000,
            },
        ],
        vec![ResidualClaimHolder {
            holder_id: "sovereign-compute-coop".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "contrato-infra-2026".to_string(),
            control_share_bps: POL_G3_TOTAL_CONTROL_SHARE_BPS,
        }],
        vec![
            ResidualClaimHolder {
                holder_id: "data-stewards-guild".to_string(),
                jurisdiction: "BR".to_string(),
                legal_basis: "lgpd-fiduciario-v1".to_string(),
                control_share_bps: 7_500,
            },
            ResidualClaimHolder {
                holder_id: "open-commons-trust".to_string(),
                jurisdiction: "EU".to_string(),
                legal_basis: "data-governance-act-2026".to_string(),
                control_share_bps: 2_500,
            },
        ],
    )
    .expect("registro válido de residual_claims deve ser aceito")
}

fn valid_input() -> ComplianceCardInput {
    ComplianceCardInput {
        workload_id: Some("spiffe://arkhe.local/ns/prod/sa/agi-n1-copilot".to_string()),
        model_version: Some("arkhe-n1-2026.12.22@sha256:abcdef0123456789".to_string()),
        red_team_evaluation: Some("redteam-report-v4:sha256:99887766554433221100".to_string()),
        lgpd_scope: Some(
            "consent_scope=atendimento-v2;base_legal=art7-I;pii_sanitized=true".to_string(),
        ),
        generated_at_utc: "2026-12-22T12:00:00Z".to_string(),
        residual_claims: Some(valid_residual_claims()),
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

#[test]
fn pol_g3_rejects_incomplete_residual_claims_for_model_compute_or_data() {
    // 1. Ausência completa de residual_claims falha de modo fechado.
    let mut missing_all = valid_input();
    missing_all.residual_claims = None;
    assert_eq!(
        ComplianceModelCard::generate(&missing_all),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "residual_claims".to_string(),
        })
    );

    // 2. Ausência de detentores em qualquer um dos 3 ativos críticos (`model`, `compute`, `data`) falha.
    let mut missing_model = valid_residual_claims();
    missing_model.model.clear();
    let mut input_missing_model = valid_input();
    input_missing_model.residual_claims = Some(missing_model);
    assert_eq!(
        ComplianceModelCard::generate(&input_missing_model),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "residual_claims.model".to_string(),
        })
    );

    let mut missing_compute = valid_residual_claims();
    missing_compute.compute.clear();
    let mut input_missing_compute = valid_input();
    input_missing_compute.residual_claims = Some(missing_compute);
    assert_eq!(
        ComplianceModelCard::generate(&input_missing_compute),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "residual_claims.compute".to_string(),
        })
    );

    let mut missing_data = valid_residual_claims();
    missing_data.data.clear();
    let mut input_missing_data = valid_input();
    input_missing_data.residual_claims = Some(missing_data);
    assert_eq!(
        ComplianceModelCard::generate(&input_missing_data),
        Err(ComplianceCardError::MissingMandatoryEvidence {
            field: "residual_claims.data".to_string(),
        })
    );

    // 3. Soma de control_share_bps diferente de 10_000 bps falha de modo fechado.
    let invalid_sum = ResidualClaimsRegistry::new(
        vec![ResidualClaimHolder {
            holder_id: "arkhe-foundation".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "estatuto-social-art-4".to_string(),
            control_share_bps: 9_500,
        }],
        vec![ResidualClaimHolder {
            holder_id: "sovereign-compute-coop".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "contrato-infra-2026".to_string(),
            control_share_bps: 10_000,
        }],
        vec![ResidualClaimHolder {
            holder_id: "data-stewards-guild".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "lgpd-fiduciario-v1".to_string(),
            control_share_bps: 10_000,
        }],
    );
    assert!(matches!(
        invalid_sum,
        Err(ComplianceCardError::InvalidEvidence { ref field, .. })
            if field == "residual_claims.model.control_share_bps"
    ));

    // 4. Campos obrigatórios em branco (`holder_id`, `jurisdiction`, `legal_basis`) falham.
    let blank_legal_basis = ResidualClaimsRegistry::new(
        vec![ResidualClaimHolder {
            holder_id: "arkhe-foundation".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "   ".to_string(),
            control_share_bps: 10_000,
        }],
        vec![ResidualClaimHolder {
            holder_id: "sovereign-compute-coop".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "contrato-infra-2026".to_string(),
            control_share_bps: 10_000,
        }],
        vec![ResidualClaimHolder {
            holder_id: "data-stewards-guild".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "lgpd-fiduciario-v1".to_string(),
            control_share_bps: 10_000,
        }],
    );
    assert!(matches!(
        blank_legal_basis,
        Err(ComplianceCardError::InvalidEvidence { ref field, .. })
            if field == "residual_claims.model.legal_basis"
    ));
}

#[test]
fn pol_g3_residual_claims_digest_is_deterministic_under_permutation_and_nfc() {
    // Normalização Unicode NFC: NFD ("Fundac\u{0327}a\u{0303}o") vs NFC ("Fundação")
    // e permutação de detentores devem gerar exatamente o mesmo audit_digest.
    let reg_a = ResidualClaimsRegistry::new(
        vec![
            ResidualClaimHolder {
                holder_id: "Fundac\u{0327}a\u{0303}o Arkhe".to_string(),
                jurisdiction: "BR".to_string(),
                legal_basis: "estatuto-social-art-4".to_string(),
                control_share_bps: 6_000,
            },
            ResidualClaimHolder {
                holder_id: "public-research-trust".to_string(),
                jurisdiction: "EU".to_string(),
                legal_basis: "public-mandate-2026".to_string(),
                control_share_bps: 4_000,
            },
        ],
        vec![ResidualClaimHolder {
            holder_id: "sovereign-compute-coop".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "contrato-infra-2026".to_string(),
            control_share_bps: 10_000,
        }],
        vec![ResidualClaimHolder {
            holder_id: "data-stewards-guild".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "lgpd-fiduciario-v1".to_string(),
            control_share_bps: 10_000,
        }],
    )
    .expect("registro NFD válido deve normalizar para NFC");

    let reg_b = ResidualClaimsRegistry::new(
        vec![
            ResidualClaimHolder {
                holder_id: "public-research-trust".to_string(),
                jurisdiction: "EU".to_string(),
                legal_basis: "public-mandate-2026".to_string(),
                control_share_bps: 4_000,
            },
            ResidualClaimHolder {
                holder_id: "Fundação Arkhe".to_string(),
                jurisdiction: "BR".to_string(),
                legal_basis: "estatuto-social-art-4".to_string(),
                control_share_bps: 6_000,
            },
        ],
        vec![ResidualClaimHolder {
            holder_id: "sovereign-compute-coop".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "contrato-infra-2026".to_string(),
            control_share_bps: 10_000,
        }],
        vec![ResidualClaimHolder {
            holder_id: "data-stewards-guild".to_string(),
            jurisdiction: "BR".to_string(),
            legal_basis: "lgpd-fiduciario-v1".to_string(),
            control_share_bps: 10_000,
        }],
    )
    .expect("registro NFC permutado deve ser válido");

    assert_eq!(reg_a.audit_digest.len(), 64);
    assert_eq!(reg_a.audit_digest, reg_b.audit_digest);
    assert_eq!(reg_a.model, reg_b.model);
    assert!(reg_a.verify_audit_digest());

    // Qualquer adulteração no digest é detectada fail-closed.
    let mut tampered = reg_a.clone();
    tampered.audit_digest = "0".repeat(64);
    assert!(!tampered.verify_audit_digest());
    let mut tampered_input = valid_input();
    tampered_input.residual_claims = Some(tampered);
    assert!(matches!(
        ComplianceModelCard::generate(&tampered_input),
        Err(ComplianceCardError::InvalidEvidence { ref field, .. })
            if field == "residual_claims.audit_digest"
    ));
}

#[test]
fn pol_g1_concentration_card_fails_closed_on_missing_dimension() {
    use arkhe_governance::political_economy::{
        compute_hhi_bps, ConcentrationSnapshot, DimensionConcentration, PoliticalEconomyError,
        PowerDimension, SignedConcentrationCard, POL_G1_SCHEMA_VERSION,
    };
    use ed25519_dalek::SigningKey;

    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let verifying_key = signing_key.verifying_key();

    // Cálculo determinístico de HHI em inteiros bps (duopólio 60%/40% => 5200 bps).
    assert_eq!(compute_hhi_bps(&[6_000, 4_000]), Ok(5_200));
    assert_eq!(compute_hhi_bps(&[5_000, 5_000]), Ok(5_000));
    assert_eq!(compute_hhi_bps(&[10_000]), Ok(10_000));
    assert_eq!(
        compute_hhi_bps(&[6_000, 3_000]),
        Err(PoliticalEconomyError::InvalidSharesSum {
            expected: 10_000,
            actual: 9_000,
        })
    );

    let full_dimensions = vec![
        DimensionConcentration::from_shares(PowerDimension::Market, &[5_000, 3_000, 2_000])
            .expect("dimensão Market válida"),
        DimensionConcentration::from_shares(PowerDimension::Compute, &[7_000, 3_000])
            .expect("dimensão Compute válida"),
        DimensionConcentration::from_shares(PowerDimension::Data, &[4_000, 4_000, 2_000])
            .expect("dimensão Data válida"),
        DimensionConcentration::from_shares(
            PowerDimension::BargainingPower,
            &[6_000, 2_500, 1_500],
        )
        .expect("dimensão BargainingPower válida"),
    ];

    let valid_snapshot = ConcentrationSnapshot {
        snapshot_id: "pol-g1-2026-q4-br-ai".to_string(),
        region: "BR".to_string(),
        sector: "CNAE-6201".to_string(),
        observed_at_utc: "2026-12-24T12:00:00Z".to_string(),
        dimensions: full_dimensions.clone(),
    };

    let card = SignedConcentrationCard::issue(&valid_snapshot, "gov-key-v1", &signing_key)
        .expect("snapshot completo e válido deve emitir cartão assinado");
    assert_eq!(card.schema_version, POL_G1_SCHEMA_VERSION);
    assert_eq!(card.sha256_digest.len(), 64);
    assert_eq!(card.signature_hex.len(), 128);
    assert!(
        card.verify(&verifying_key).is_ok(),
        "assinatura Ed25519 válida deve passar na verificação"
    );

    // Qualquer adulteração no conteúdo do cartão deve falhar fechado na verificação.
    let mut tampered = card.clone();
    tampered.snapshot.dimensions[0].hhi_bps = 9_999;
    assert_eq!(
        tampered.verify(&verifying_key),
        Err(PoliticalEconomyError::InvalidSignature)
    );

    // Fail-closed: remover qualquer uma das 4 dimensões obrigatórias bloqueia a emissão.
    for missing in PowerDimension::ALL {
        let incomplete_dims: Vec<DimensionConcentration> = full_dimensions
            .iter()
            .filter(|d| d.dimension != missing)
            .cloned()
            .collect();
        let incomplete_snapshot = ConcentrationSnapshot {
            dimensions: incomplete_dims,
            ..valid_snapshot.clone()
        };
        assert_eq!(
            SignedConcentrationCard::issue(&incomplete_snapshot, "gov-key-v1", &signing_key),
            Err(PoliticalEconomyError::MissingDimension { dimension: missing }),
            "snapshot sem a dimensão {:?} deve falhar fechado",
            missing
        );
    }

    assert_eq!(
        compute_hhi_bps(&[10_000, 0]),
        Err(PoliticalEconomyError::OutOfRangeBps {
            field: "shares_bps".to_string(),
            value: 0,
        })
    );

    // Fail-closed: região fora da allowlist e bps fora de 1..=10_000 devem ser rejeitados.
    let mut bad_region = valid_snapshot.clone();
    bad_region.region = "unlisted-region-tenant-42".to_string();
    assert_eq!(
        SignedConcentrationCard::issue(&bad_region, "gov-key-v1", &signing_key),
        Err(PoliticalEconomyError::UnlistedRegion {
            region: "unlisted-region-tenant-42".to_string(),
        })
    );

    let mut zero_hhi = valid_snapshot.clone();
    zero_hhi.dimensions[0].hhi_bps = 0;
    assert_eq!(
        SignedConcentrationCard::issue(&zero_hhi, "gov-key-v1", &signing_key),
        Err(PoliticalEconomyError::OutOfRangeBps {
            field: "market.hhi_bps".to_string(),
            value: 0,
        })
    );

    let mut zero_top_share = valid_snapshot.clone();
    zero_top_share.dimensions[0].top_actor_share_bps = 0;
    assert_eq!(
        SignedConcentrationCard::issue(&zero_top_share, "gov-key-v1", &signing_key),
        Err(PoliticalEconomyError::OutOfRangeBps {
            field: "market.top_actor_share_bps".to_string(),
            value: 0,
        })
    );

    let mut bad_bps = valid_snapshot;
    bad_bps.dimensions[0].hhi_bps = 10_001;
    assert_eq!(
        SignedConcentrationCard::issue(&bad_bps, "gov-key-v1", &signing_key),
        Err(PoliticalEconomyError::OutOfRangeBps {
            field: "market.hhi_bps".to_string(),
            value: 10_001,
        })
    );
}

#[test]
fn pol_g1_concentration_card_rejects_zero_hhi_or_top_actor_share_bps() {
    use arkhe_governance::political_economy::{
        ConcentrationSnapshot, DimensionConcentration, PoliticalEconomyError, PowerDimension,
        SignedConcentrationCard,
    };
    use ed25519_dalek::SigningKey;

    let signing_key = SigningKey::from_bytes(&[77u8; 32]);

    let base_snapshot = ConcentrationSnapshot {
        snapshot_id: "pol-g1-2026-q4-zero-bps".to_string(),
        region: "BR".to_string(),
        sector: "CNAE-6201".to_string(),
        observed_at_utc: "2026-12-27T12:00:00Z".to_string(),
        dimensions: vec![
            DimensionConcentration::from_shares(PowerDimension::Market, &[5_000, 3_000, 2_000])
                .expect("dimensão Market válida"),
            DimensionConcentration::from_shares(PowerDimension::Compute, &[7_000, 3_000])
                .expect("dimensão Compute válida"),
            DimensionConcentration::from_shares(PowerDimension::Data, &[4_000, 4_000, 2_000])
                .expect("dimensão Data válida"),
            DimensionConcentration::from_shares(
                PowerDimension::BargainingPower,
                &[6_000, 2_500, 1_500],
            )
            .expect("dimensão BargainingPower válida"),
        ],
    };

    // 1. Construção direta com hhi_bps == 0 deve falhar fechado em validate() e issue().
    let mut zero_hhi = base_snapshot.clone();
    zero_hhi.dimensions[0] = DimensionConcentration {
        dimension: PowerDimension::Market,
        hhi_bps: 0,
        top_actor_share_bps: 5_000,
        participant_count: 3,
    };
    let expected_zero_hhi = PoliticalEconomyError::OutOfRangeBps {
        field: "market.hhi_bps".to_string(),
        value: 0,
    };
    assert_eq!(zero_hhi.validate(), Err(expected_zero_hhi.clone()));
    assert_eq!(
        SignedConcentrationCard::issue(&zero_hhi, "gov-key-v1", &signing_key),
        Err(expected_zero_hhi)
    );

    // 2. Construção direta com top_actor_share_bps == 0 deve falhar fechado em validate() e issue().
    let mut zero_top_share = base_snapshot.clone();
    zero_top_share.dimensions[1] = DimensionConcentration {
        dimension: PowerDimension::Compute,
        hhi_bps: 5_800,
        top_actor_share_bps: 0,
        participant_count: 2,
    };
    let expected_zero_top = PoliticalEconomyError::OutOfRangeBps {
        field: "compute.top_actor_share_bps".to_string(),
        value: 0,
    };
    assert_eq!(zero_top_share.validate(), Err(expected_zero_top.clone()));
    assert_eq!(
        SignedConcentrationCard::issue(&zero_top_share, "gov-key-v1", &signing_key),
        Err(expected_zero_top)
    );

    // 3. Desserialização JSON de DimensionConcentration com hhi_bps == 0 ou top_actor_share_bps == 0.
    let zero_hhi_dim: DimensionConcentration = serde_json::from_str(
        r#"{"dimension":"data","hhi_bps":0,"top_actor_share_bps":4000,"participant_count":3}"#,
    )
    .expect("JSON de DimensionConcentration com hhi_bps=0 deve desserializar");
    let mut deser_zero_hhi = base_snapshot.clone();
    deser_zero_hhi.dimensions[2] = zero_hhi_dim;
    let expected_deser_hhi = PoliticalEconomyError::OutOfRangeBps {
        field: "data.hhi_bps".to_string(),
        value: 0,
    };
    assert_eq!(deser_zero_hhi.validate(), Err(expected_deser_hhi.clone()));
    assert_eq!(
        SignedConcentrationCard::issue(&deser_zero_hhi, "gov-key-v1", &signing_key),
        Err(expected_deser_hhi)
    );

    let zero_top_dim: DimensionConcentration = serde_json::from_str(
        r#"{"dimension":"bargaining_power","hhi_bps":4450,"top_actor_share_bps":0,"participant_count":3}"#,
    )
    .expect("JSON de DimensionConcentration com top_actor_share_bps=0 deve desserializar");
    let mut deser_zero_top = base_snapshot;
    deser_zero_top.dimensions[3] = zero_top_dim;
    let expected_deser_top = PoliticalEconomyError::OutOfRangeBps {
        field: "bargaining_power.top_actor_share_bps".to_string(),
        value: 0,
    };
    assert_eq!(deser_zero_top.validate(), Err(expected_deser_top.clone()));
    assert_eq!(
        SignedConcentrationCard::issue(&deser_zero_top, "gov-key-v1", &signing_key),
        Err(expected_deser_top)
    );
}

#[test]
fn compliance_card_input_rejects_unknown_fields_fail_closed() {
    let mut obj = serde_json::to_value(valid_input())
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    obj.insert("shadow_override".into(), serde_json::json!(true));
    let err = serde_json::from_value::<ComplianceCardInput>(serde_json::Value::Object(obj))
        .expect_err("ComplianceCardInput deve rejeitar campo desconhecido");
    assert!(err.to_string().contains("unknown field"), "erro: {err}");
}
