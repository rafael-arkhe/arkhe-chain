use arkhe_depin::{
    adapters::{
        filecoin::{FilecoinAdapter, FilecoinDealReceipt},
        gensyn::{GensynAdapter, VerdeReceipt},
        helium::{HeliumAdapter, HeliumWitnessReceipt},
        validate_native_receipt, validate_native_receipt_with_guard,
        vangrid::{VangridAdapter, VangridJobReceipt},
        ReceiptAdapter,
    },
    attestation::NrasAttestationPort,
    proof::{CompositeProof, Mmr},
    types::AttestedReceipt,
    Error, ProductionGuard, SYNTHETIC_TEST_ONLY,
};

#[test]
fn filecoin_helium_vangrid_normalize_validate_and_anchor() {
    let filecoin: FilecoinDealReceipt =
        serde_json::from_str(include_str!("../fixtures/filecoin_deal.synthetic.json")).unwrap();
    let helium: HeliumWitnessReceipt =
        serde_json::from_str(include_str!("../fixtures/helium_witness.synthetic.json")).unwrap();
    let vangrid: VangridJobReceipt =
        serde_json::from_str(include_str!("../fixtures/vangrid_job.synthetic.json")).unwrap();

    // Adaptadores sintéticos só normalizam/validam sob guarda explícito SYNTHETIC_TEST_ONLY.
    let synthetic_guard = ProductionGuard::synthetic_test_only();
    let receipts = [
        FilecoinAdapter::normalize_with_guard(&filecoin, &synthetic_guard).unwrap(),
        HeliumAdapter::normalize_with_guard(&helium, &synthetic_guard).unwrap(),
        VangridAdapter::normalize_with_guard(&vangrid, &synthetic_guard).unwrap(),
    ];
    for receipt in &receipts {
        validate_native_receipt_with_guard(receipt, &synthetic_guard).unwrap();
    }

    let mut mmr = Mmr::new();
    for receipt in receipts {
        let proof = CompositeProof::anchor_with_guard(
            &AttestedReceipt {
                receipt,
                hardware_attestation: None,
            },
            &mut mmr,
            &synthetic_guard,
        )
        .unwrap();
        proof
            .verify_with_guard(&mmr.checkpoint().unwrap(), &synthetic_guard)
            .unwrap();
    }
}

#[test]
fn providers_reject_invalid_fields() {
    let synthetic_guard = ProductionGuard::synthetic_test_only();
    let mut filecoin: FilecoinDealReceipt =
        serde_json::from_str(include_str!("../fixtures/filecoin_deal.synthetic.json")).unwrap();
    filecoin.piece_cid.clear();
    assert!(matches!(
        FilecoinAdapter::normalize_with_guard(&filecoin, &synthetic_guard),
        Err(Error::InvalidReceipt(_))
    ));

    let mut helium: HeliumWitnessReceipt =
        serde_json::from_str(include_str!("../fixtures/helium_witness.synthetic.json")).unwrap();
    helium.witnesses.push(helium.witnesses[0].clone());
    assert!(matches!(
        HeliumAdapter::normalize_with_guard(&helium, &synthetic_guard),
        Err(Error::InvalidReceipt(_))
    ));

    let mut vangrid: VangridJobReceipt =
        serde_json::from_str(include_str!("../fixtures/vangrid_job.synthetic.json")).unwrap();
    vangrid.completed_at = -1;
    assert!(matches!(
        VangridAdapter::normalize_with_guard(&vangrid, &synthetic_guard),
        Err(Error::InvalidReceipt(_))
    ));
}

#[test]
fn receipt_adapter_trait_object_style_calls() {
    let synthetic_guard = ProductionGuard::synthetic_test_only();

    let helium: HeliumWitnessReceipt =
        serde_json::from_str(include_str!("../fixtures/helium_witness.synthetic.json")).unwrap();
    assert!(matches!(
        <HeliumAdapter as ReceiptAdapter>::normalize(&helium),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    let native_helium = HeliumAdapter::normalize_with_guard(&helium, &synthetic_guard).unwrap();
    HeliumAdapter::validate_with_guard(&native_helium, &synthetic_guard).unwrap();
    assert!(matches!(
        <HeliumAdapter as ReceiptAdapter>::validate(&native_helium),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

    let filecoin: FilecoinDealReceipt =
        serde_json::from_str(include_str!("../fixtures/filecoin_deal.synthetic.json")).unwrap();
    assert!(matches!(
        <FilecoinAdapter as ReceiptAdapter>::normalize(&filecoin),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

    let gensyn: VerdeReceipt = serde_json::from_str(include_str!(
        "../fixtures/gensyn_verde_receipt.synthetic.json"
    ))
    .unwrap();
    assert!(matches!(
        <GensynAdapter as ReceiptAdapter>::normalize(&gensyn),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

    let vangrid: VangridJobReceipt =
        serde_json::from_str(include_str!("../fixtures/vangrid_job.synthetic.json")).unwrap();
    assert!(matches!(
        <VangridAdapter as ReceiptAdapter>::normalize(&vangrid),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
}

#[test]
fn neg_p4_synthetic_filecoin_adapter_must_reject_in_production() {
    assert_eq!(FilecoinAdapter::STATUS, SYNTHETIC_TEST_ONLY);

    let filecoin: FilecoinDealReceipt =
        serde_json::from_str(include_str!("../fixtures/filecoin_deal.synthetic.json")).unwrap();

    // Todas as entradas default (produção) devem falhar fechado com SyntheticAdapterBlocked.
    assert!(matches!(
        FilecoinAdapter::normalize(&filecoin),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        filecoin.to_native_receipt(),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        FilecoinAdapter::normalize_with_guard(&filecoin, &ProductionGuard::default()),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

    // Mesmo um recibo sintético previamente construído em teste deve ser rejeitado nas rotas de produção.
    let synthetic_native = filecoin
        .to_native_receipt_with_guard(&ProductionGuard::synthetic_test_only())
        .unwrap();

    assert!(matches!(
        FilecoinAdapter::validate(&synthetic_native),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        validate_native_receipt(&synthetic_native),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

    // Consumidor CompositeProof::anchor deve falhar fechado e não mutar o MMR.
    let mut mmr = Mmr::new();
    let anchor_result = CompositeProof::anchor(
        &AttestedReceipt {
            receipt: synthetic_native,
            hardware_attestation: None,
        },
        &mut mmr,
    );
    assert!(matches!(
        anchor_result,
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(mmr.checkpoint().is_err());
}

#[test]
fn neg_p4_synthetic_gensyn_helium_vangrid_must_reject_in_production() {
    assert_eq!(GensynAdapter::STATUS, SYNTHETIC_TEST_ONLY);
    assert_eq!(HeliumAdapter::STATUS, SYNTHETIC_TEST_ONLY);
    assert_eq!(VangridAdapter::STATUS, SYNTHETIC_TEST_ONLY);

    let synthetic_guard = ProductionGuard::synthetic_test_only();
    let prod_guard = ProductionGuard::default();

    // --- Gensyn ---
    let gensyn: VerdeReceipt = serde_json::from_str(include_str!(
        "../fixtures/gensyn_verde_receipt.synthetic.json"
    ))
    .unwrap();
    assert!(matches!(
        GensynAdapter::normalize(&gensyn),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        gensyn.to_native_receipt(),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        GensynAdapter::normalize_with_guard(&gensyn, &prod_guard),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    let synthetic_gensyn = gensyn
        .to_native_receipt_with_guard(&synthetic_guard)
        .unwrap();
    assert!(matches!(
        GensynAdapter::validate(&synthetic_gensyn),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        validate_native_receipt(&synthetic_gensyn),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    let mut mmr = Mmr::new();
    assert!(matches!(
        CompositeProof::anchor(
            &AttestedReceipt {
                receipt: synthetic_gensyn,
                hardware_attestation: None,
            },
            &mut mmr,
        ),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(mmr.checkpoint().is_err());

    // --- Helium ---
    let helium: HeliumWitnessReceipt =
        serde_json::from_str(include_str!("../fixtures/helium_witness.synthetic.json")).unwrap();
    assert!(matches!(
        HeliumAdapter::normalize(&helium),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        helium.to_native_receipt(),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        HeliumAdapter::normalize_with_guard(&helium, &prod_guard),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    let synthetic_helium = helium
        .to_native_receipt_with_guard(&synthetic_guard)
        .unwrap();
    assert!(matches!(
        HeliumAdapter::validate(&synthetic_helium),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        validate_native_receipt(&synthetic_helium),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    let mut mmr = Mmr::new();
    assert!(matches!(
        CompositeProof::anchor(
            &AttestedReceipt {
                receipt: synthetic_helium,
                hardware_attestation: None,
            },
            &mut mmr,
        ),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(mmr.checkpoint().is_err());

    // --- Vangrid ---
    let vangrid: VangridJobReceipt =
        serde_json::from_str(include_str!("../fixtures/vangrid_job.synthetic.json")).unwrap();
    assert!(matches!(
        VangridAdapter::normalize(&vangrid),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        vangrid.to_native_receipt(),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        VangridAdapter::normalize_with_guard(&vangrid, &prod_guard),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    let synthetic_vangrid = vangrid
        .to_native_receipt_with_guard(&synthetic_guard)
        .unwrap();
    assert!(matches!(
        VangridAdapter::validate(&synthetic_vangrid),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(matches!(
        validate_native_receipt(&synthetic_vangrid),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    let mut mmr = Mmr::new();
    assert!(matches!(
        CompositeProof::anchor(
            &AttestedReceipt {
                receipt: synthetic_vangrid,
                hardware_attestation: None,
            },
            &mut mmr,
        ),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));
    assert!(mmr.checkpoint().is_err());
}

#[test]
fn nras_jwks_rejects_unknown_fields_and_duplicate_keys() {
    // Baseline válido deve continuar aceito.
    let valid_jwks = include_str!("../fixtures/nras_jwks.fixture.json");
    assert!(NrasAttestationPort::from_jwks_json(valid_jwks).is_ok());

    // Campo desconhecido no documento JWKS deve ser rejeitado (deny_unknown_fields).
    let unknown_doc_field = r#"{
        "keys": [{
            "kty": "oct",
            "kid": "arkhe-nras-fixture-1",
            "alg": "HS256",
            "k": "YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ"
        }],
        "extra_field": true
    }"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(unknown_doc_field),
        Err(Error::InvalidAttestation("invalid JWKS JSON"))
    ));

    // Campo desconhecido em JwksKey deve ser rejeitado (deny_unknown_fields).
    let unknown_key_field = r#"{
        "keys": [{
            "kty": "oct",
            "kid": "arkhe-nras-fixture-1",
            "alg": "HS256",
            "k": "YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ",
            "use": "sig"
        }]
    }"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(unknown_key_field),
        Err(Error::InvalidAttestation("invalid JWKS JSON"))
    ));

    // Chave duplicada no nível raiz deve ser rejeitada (F0.1).
    let duplicate_top_level = r#"{
        "keys": [],
        "keys": [{
            "kty": "oct",
            "kid": "arkhe-nras-fixture-1",
            "alg": "HS256",
            "k": "YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ"
        }]
    }"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(duplicate_top_level),
        Err(Error::InvalidAttestation("invalid JWKS JSON"))
    ));

    // Chave duplicada em objeto aninhado JwksKey deve ser rejeitada (F0.1).
    let duplicate_nested_key = r#"{
        "keys": [{
            "kty": "oct",
            "kid": "attacker-key",
            "kid": "arkhe-nras-fixture-1",
            "alg": "HS256",
            "k": "YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ"
        }]
    }"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(duplicate_nested_key),
        Err(Error::InvalidAttestation("invalid JWKS JSON"))
    ));
}
