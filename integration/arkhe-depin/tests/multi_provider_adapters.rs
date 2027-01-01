use arkhe_core::Digest32;
#[cfg(feature = "synthetic-adapters")]
use arkhe_depin::adapters::validate_native_receipt_with_guard;
use arkhe_depin::{
    adapters::{
        filecoin::{FilecoinAdapter, FilecoinDealReceipt},
        gensyn::{GensynAdapter, VerdeReceipt},
        helium::{HeliumAdapter, HeliumWitnessReceipt},
        validate_native_receipt,
        vangrid::{VangridAdapter, VangridJobReceipt},
        ReceiptAdapter,
    },
    attestation::{AttestationVerdict, NrasAttestationPort, NrasChallenge},
    proof::{CompositeProof, Mmr},
    types::{AttestedReceipt, DePINProvider, NativeReceipt, ReceiptKind},
    Error, ProductionGuard, SYNTHETIC_TEST_ONLY,
};
use base64::Engine;
use jsonwebtoken::{crypto::sign, Algorithm, EncodingKey};

#[test]
fn production_build_blocks_all_synthetic_depin_adapters() {
    assert_eq!(FilecoinAdapter::STATUS, SYNTHETIC_TEST_ONLY);
    assert_eq!(GensynAdapter::STATUS, SYNTHETIC_TEST_ONLY);
    assert_eq!(HeliumAdapter::STATUS, SYNTHETIC_TEST_ONLY);
    assert_eq!(VangridAdapter::STATUS, SYNTHETIC_TEST_ONLY);

    assert!(ProductionGuard::default().is_production());
    assert!(matches!(
        ProductionGuard::production().ensure_synthetic_allowed("TestAdapter", "blocked"),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "TestAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

    let filecoin: FilecoinDealReceipt =
        serde_json::from_str(include_str!("../fixtures/filecoin_deal.synthetic.json")).unwrap();
    let gensyn: VerdeReceipt = serde_json::from_str(include_str!(
        "../fixtures/gensyn_verde_receipt.synthetic.json"
    ))
    .unwrap();
    let helium: HeliumWitnessReceipt =
        serde_json::from_str(include_str!("../fixtures/helium_witness.synthetic.json")).unwrap();
    let vangrid: VangridJobReceipt =
        serde_json::from_str(include_str!("../fixtures/vangrid_job.synthetic.json")).unwrap();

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
        <FilecoinAdapter as ReceiptAdapter>::normalize(&filecoin),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "FilecoinAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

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
        <GensynAdapter as ReceiptAdapter>::normalize(&gensyn),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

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
        <HeliumAdapter as ReceiptAdapter>::normalize(&helium),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "HeliumAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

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
        <VangridAdapter as ReceiptAdapter>::normalize(&vangrid),
        Err(Error::SyntheticAdapterBlocked {
            adapter: "VangridAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        })
    ));

    // Mesmo um NativeReceipt pré-construído para qualquer provedor sintético deve ser bloqueado
    // em validate, validate_native_receipt e CompositeProof::anchor sem mutar o MMR.
    let cases = [
        (
            "FilecoinAdapter",
            DePINProvider::Filecoin,
            ReceiptKind::FilecoinDeal,
            serde_json::to_vec(&filecoin).unwrap(),
            filecoin.sealed_at,
        ),
        (
            "GensynAdapter",
            DePINProvider::Gensyn,
            ReceiptKind::VerdeArbitration,
            serde_json::to_vec(&gensyn).unwrap(),
            gensyn.completed_at,
        ),
        (
            "HeliumAdapter",
            DePINProvider::Helium,
            ReceiptKind::HeliumWitness,
            serde_json::to_vec(&helium).unwrap(),
            helium.observed_at,
        ),
        (
            "VangridAdapter",
            DePINProvider::Vangrid,
            ReceiptKind::VangridJob,
            serde_json::to_vec(&vangrid).unwrap(),
            vangrid.completed_at,
        ),
    ];

    let mut mmr = Mmr::new();
    for (expected_adapter, provider, kind, payload, issued_at) in cases {
        let native = NativeReceipt {
            provider,
            kind,
            receipt_hash: Digest32::blake3(b"ARKHE/DEPIN/RECEIPT/v1", &payload),
            payload,
            issued_at,
        };
        assert!(matches!(
            validate_native_receipt(&native),
            Err(Error::SyntheticAdapterBlocked {
                adapter,
                status: SYNTHETIC_TEST_ONLY,
                ..
            }) if adapter == expected_adapter
        ));
        let anchor_res = CompositeProof::anchor(
            &AttestedReceipt {
                receipt: native,
                hardware_attestation: None,
            },
            &mut mmr,
        );
        assert!(matches!(
            anchor_res,
            Err(Error::SyntheticAdapterBlocked {
                adapter,
                status: SYNTHETIC_TEST_ONLY,
                ..
            }) if adapter == expected_adapter
        ));
    }
    assert!(mmr.checkpoint().is_err());
}

#[test]
fn nras_jwks_and_jwt_reject_duplicate_keys_and_unknown_fields() {
    const JWKS: &str = include_str!("../fixtures/nras_jwks.fixture.json");
    const SECRET: &[u8] = b"arkhe-nras-fixture-secret-key-32b!";

    let mint_raw = |header_json: &str, payload_json: &str| -> String {
        let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header_json);
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload_json);
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = sign(
            signing_input.as_bytes(),
            &EncodingKey::from_secret(SECRET),
            Algorithm::HS256,
        )
        .unwrap();
        format!("{signing_input}.{sig}")
    };

    let now = 1_780_000_000i64;
    let challenge = NrasChallenge {
        nonce: [7u8; 32],
        issued_at: now,
        max_age_secs: 300,
    };
    let nonce_hex = hex::encode(challenge.nonce);

    let port = NrasAttestationPort::from_jwks_json(JWKS).unwrap();
    let valid_header = r#"{"typ":"JWT","alg":"HS256","kid":"arkhe-nras-fixture-1"}"#;
    let valid_payload = format!(
        r#"{{"nonce":"{nonce_hex}","iat":{now},"exp":{},"x_arkhe_profile":"arkhe-nras-fixture-v1"}}"#,
        now + 120
    );
    let valid_jwt = mint_raw(valid_header, &valid_payload);
    assert!(matches!(
        port.verify(&valid_jwt, &challenge, now),
        AttestationVerdict::Verified { .. }
    ));

    // JWKS: chaves duplicadas na raiz e em objetos internos devem falhar (F0.1).
    let dup_jwks_root = r#"{"keys":[{"kty":"oct","kid":"arkhe-nras-fixture-1","alg":"HS256","k":"YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ"}],"keys":[{"kty":"oct","kid":"arkhe-nras-fixture-1","alg":"HS256","k":"YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ"}]}"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(dup_jwks_root),
        Err(Error::InvalidAttestation(_))
    ));
    let dup_jwks_key = r#"{"keys":[{"kty":"oct","kty":"oct","kid":"arkhe-nras-fixture-1","alg":"HS256","k":"YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ"}]}"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(dup_jwks_key),
        Err(Error::InvalidAttestation(_))
    ));

    // JWKS: campos desconhecidos devem falhar (deny_unknown_fields).
    let unknown_jwks_root = r#"{"keys":[{"kty":"oct","kid":"arkhe-nras-fixture-1","alg":"HS256","k":"YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ"}],"extra":"nope"}"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(unknown_jwks_root),
        Err(Error::InvalidAttestation(_))
    ));
    let unknown_jwks_key = r#"{"keys":[{"kty":"oct","kid":"arkhe-nras-fixture-1","alg":"HS256","k":"YXJraGUtbnJhcy1maXh0dXJlLXNlY3JldC1rZXktMzJiIQ","extra":true}]}"#;
    assert!(matches!(
        NrasAttestationPort::from_jwks_json(unknown_jwks_key),
        Err(Error::InvalidAttestation(_))
    ));

    // DTOs públicos NRAS: deny_unknown_fields.
    let unknown_challenge = r#"{"nonce":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"issued_at":1,"max_age_secs":60,"extra":1}"#;
    assert!(serde_json::from_str::<NrasChallenge>(unknown_challenge).is_err());
    let unknown_verdict = r#"{"status":"denied","reason":"x","extra":1}"#;
    assert!(serde_json::from_str::<AttestationVerdict>(unknown_verdict).is_err());

    // JWT header com chave duplicada (assinatura válida) deve ser negado antes de decode.
    let dup_header = r#"{"typ":"JWT","alg":"HS256","kid":"other","kid":"arkhe-nras-fixture-1"}"#;
    let jwt_dup_header = mint_raw(dup_header, &valid_payload);
    assert!(matches!(
        port.verify(&jwt_dup_header, &challenge, now),
        AttestationVerdict::Denied { .. }
    ));

    // JWT header com campo desconhecido (assinatura válida) deve ser negado.
    let unknown_header =
        r#"{"typ":"JWT","alg":"HS256","kid":"arkhe-nras-fixture-1","jku":"https://evil.example"}"#;
    let jwt_unknown_header = mint_raw(unknown_header, &valid_payload);
    assert!(matches!(
        port.verify(&jwt_unknown_header, &challenge, now),
        AttestationVerdict::Denied { .. }
    ));

    // JWT payload com chave duplicada (assinatura válida) deve ser negado antes de decode.
    let dup_payload = format!(
        r#"{{"nonce":"0000","nonce":"{nonce_hex}","iat":{now},"exp":{},"x_arkhe_profile":"arkhe-nras-fixture-v1"}}"#,
        now + 120
    );
    let jwt_dup_payload = mint_raw(valid_header, &dup_payload);
    assert!(matches!(
        port.verify(&jwt_dup_payload, &challenge, now),
        AttestationVerdict::Denied { .. }
    ));

    // JWT payload com campo desconhecido (assinatura válida) deve ser negado (deny_unknown_fields).
    let unknown_payload = format!(
        r#"{{"nonce":"{nonce_hex}","iat":{now},"exp":{},"x_arkhe_profile":"arkhe-nras-fixture-v1","admin":true}}"#,
        now + 120
    );
    let jwt_unknown_payload = mint_raw(valid_header, &unknown_payload);
    assert!(matches!(
        port.verify(&jwt_unknown_payload, &challenge, now),
        AttestationVerdict::Denied { .. }
    ));
}

#[cfg(feature = "synthetic-adapters")]
#[test]
fn filecoin_helium_vangrid_normalize_validate_and_anchor() {
    let filecoin: FilecoinDealReceipt =
        serde_json::from_str(include_str!("../fixtures/filecoin_deal.synthetic.json")).unwrap();
    let helium: HeliumWitnessReceipt =
        serde_json::from_str(include_str!("../fixtures/helium_witness.synthetic.json")).unwrap();
    let vangrid: VangridJobReceipt =
        serde_json::from_str(include_str!("../fixtures/vangrid_job.synthetic.json")).unwrap();

    // Todos os adaptadores sintéticos só normalizam/validam sob guarda explícito SYNTHETIC_TEST_ONLY.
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

#[cfg(feature = "synthetic-adapters")]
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
    #[cfg(feature = "synthetic-adapters")]
    {
        let synthetic_guard = ProductionGuard::synthetic_test_only();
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
    }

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

#[cfg(feature = "synthetic-adapters")]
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

#[cfg(feature = "synthetic-adapters")]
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
        Err(Error::InvalidAttestation(
            "invalid or duplicate-key JWKS JSON"
        ))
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
        Err(Error::InvalidAttestation(
            "invalid or duplicate-key JWKS JSON"
        ))
    ));
}
