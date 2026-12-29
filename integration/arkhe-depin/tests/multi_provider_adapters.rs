use arkhe_depin::{
    adapters::{
        filecoin::{FilecoinAdapter, FilecoinDealReceipt},
        helium::{HeliumAdapter, HeliumWitnessReceipt},
        validate_native_receipt, validate_native_receipt_with_guard,
        vangrid::{VangridAdapter, VangridJobReceipt},
        ReceiptAdapter,
    },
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

    // FilecoinAdapter só normaliza/valida sob guarda explícito SYNTHETIC_TEST_ONLY.
    let synthetic_guard = ProductionGuard::synthetic_test_only();
    let synthetic_filecoin =
        FilecoinAdapter::normalize_with_guard(&filecoin, &synthetic_guard).unwrap();
    validate_native_receipt_with_guard(&synthetic_filecoin, &synthetic_guard).unwrap();

    let receipts = [
        HeliumAdapter::normalize(&helium).unwrap(),
        VangridAdapter::normalize(&vangrid).unwrap(),
    ];
    for receipt in &receipts {
        validate_native_receipt(receipt).unwrap();
    }

    let mut mmr = Mmr::new();
    for receipt in receipts {
        let proof = CompositeProof::anchor(
            &AttestedReceipt {
                receipt,
                hardware_attestation: None,
            },
            &mut mmr,
        )
        .unwrap();
        proof.verify(&mmr.checkpoint().unwrap()).unwrap();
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
    assert!(HeliumAdapter::normalize(&helium).is_err());

    let mut vangrid: VangridJobReceipt =
        serde_json::from_str(include_str!("../fixtures/vangrid_job.synthetic.json")).unwrap();
    vangrid.completed_at = -1;
    assert!(VangridAdapter::normalize(&vangrid).is_err());
}

#[test]
fn receipt_adapter_trait_object_style_calls() {
    let helium: HeliumWitnessReceipt =
        serde_json::from_str(include_str!("../fixtures/helium_witness.synthetic.json")).unwrap();
    let native = <HeliumAdapter as ReceiptAdapter>::normalize(&helium).unwrap();
    <HeliumAdapter as ReceiptAdapter>::validate(&native).unwrap();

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
