#[cfg(feature = "synthetic-adapters")]
use arkhe_depin::attestation::NrasChallenge;
#[cfg(feature = "synthetic-adapters")]
use arkhe_depin::{
    adapters::gensyn::{GensynAdapter, VerdeReceipt},
    attestation::NrasAttestationPort,
    types::HardwareAttestation,
    ProductionGuard,
};
use arkhe_depin::{
    attestation::AttestationVerdict,
    proof::Mmr,
    types::{DePINProvider, NativeReceipt, ReceiptKind},
    Error as DepinError, SYNTHETIC_TEST_ONLY,
};
use arkhe_network::{
    DistributionObservation, Error, NetworkBundle, NetworkPipeline, RequireAttestation,
};
use arkhe_p2p::verify::ExpectedDigests;
#[cfg(feature = "synthetic-adapters")]
use arkhe_p2p::{verify::DualVerifier, Limits};
#[cfg(feature = "synthetic-adapters")]
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
#[cfg(feature = "synthetic-adapters")]
use serde::Serialize;
#[cfg(feature = "synthetic-adapters")]
use std::time::Duration;

#[cfg(feature = "synthetic-adapters")]
const JWKS: &str = include_str!("../../arkhe-depin/fixtures/nras_jwks.fixture.json");
#[cfg(feature = "synthetic-adapters")]
const SECRET: &[u8] = b"arkhe-nras-fixture-secret-key-32b!";

#[cfg(feature = "synthetic-adapters")]
#[derive(Serialize)]
struct FixtureClaims {
    nonce: String,
    iat: i64,
    exp: i64,
    #[serde(rename = "x_arkhe_profile")]
    profile: String,
}

#[cfg(feature = "synthetic-adapters")]
fn gensyn_receipt(guard: &ProductionGuard) -> NativeReceipt {
    let raw: VerdeReceipt = serde_json::from_str(include_str!(
        "../../arkhe-depin/fixtures/gensyn_verde_receipt.synthetic.json"
    ))
    .unwrap();
    GensynAdapter::normalize_with_guard(&raw, guard).unwrap()
}

#[cfg(feature = "synthetic-adapters")]
fn mint_jwt(challenge: &NrasChallenge, now: i64) -> String {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("arkhe-nras-fixture-1".into());
    encode(
        &header,
        &FixtureClaims {
            nonce: hex::encode(challenge.nonce),
            iat: challenge.issued_at,
            exp: now + 120,
            profile: "arkhe-nras-fixture-v1".into(),
        },
        &EncodingKey::from_secret(SECRET),
    )
    .unwrap()
}

#[test]
fn production_pipeline_blocks_synthetic_depin_receipts() {
    let pipeline = NetworkPipeline {
        require_attestation: RequireAttestation::Optional,
    };
    let payload = br#"{"synthetic":true}"#.to_vec();
    let bundle = NetworkBundle {
        receipt: NativeReceipt {
            provider: DePINProvider::Gensyn,
            kind: ReceiptKind::VerdeArbitration,
            receipt_hash: arkhe_core::Digest32::blake3(b"ARKHE/DEPIN/RECEIPT/v1", &payload),
            payload,
            issued_at: 1_780_000_000,
        },
        distribution: None,
        attestation: AttestationVerdict::Unsupported,
    };
    let mut mmr = Mmr::new();
    assert!(matches!(
        pipeline.compose(bundle, None, &mut mmr),
        Err(Error::Depin(DepinError::SyntheticAdapterBlocked {
            adapter: "GensynAdapter",
            status: SYNTHETIC_TEST_ONLY,
            ..
        }))
    ));
    assert!(mmr.checkpoint().is_err());
}

#[cfg(feature = "synthetic-adapters")]
#[tokio::test]
async fn pipeline_roundtrip_with_p2p_and_verified_nras() {
    let guard = ProductionGuard::synthetic_test_only();
    let bytes = b"arkhe-network-fixture-blob";
    let expected = ExpectedDigests {
        sha256: {
            use sha2::{Digest, Sha256};
            Sha256::digest(bytes).into()
        },
        blake3: *blake3::hash(bytes).as_bytes(),
    };
    // DualVerifier is the only seal constructor path for VerifiedBlob.
    let limits = Limits {
        max_bytes: 1024,
        deadline: Duration::from_secs(1),
    };
    let verifier = DualVerifier::new(expected, limits).unwrap();
    let blob = verifier.verify(&bytes[..]).await.unwrap();
    let distribution =
        DistributionObservation::from_verified(&blob, 1, Some("npub-synthetic-publisher".into()));

    let now = 1_780_000_000i64;
    let challenge = NrasChallenge {
        nonce: [3u8; 32],
        issued_at: now,
        max_age_secs: 300,
    };
    let jwt = mint_jwt(&challenge, now);
    let port = NrasAttestationPort::from_jwks_json(JWKS).unwrap();
    let attestation = port.verify(&jwt, &challenge, now);
    assert!(matches!(attestation, AttestationVerdict::Verified { .. }));

    let bundle = NetworkBundle {
        receipt: gensyn_receipt(&guard),
        distribution: Some(distribution),
        attestation,
    };
    let hardware = HardwareAttestation {
        nras_jwt: Some(jwt),
        ppcie_report: None,
        nonce: challenge.nonce,
        gpu_measurement: None,
    };

    let pipeline = NetworkPipeline {
        require_attestation: RequireAttestation::Verified,
    };
    let mut mmr = Mmr::new();
    let anchored = pipeline
        .compose_with_guard(bundle, Some(hardware), &mut mmr, &guard)
        .unwrap();
    let trusted = mmr.checkpoint().unwrap();
    pipeline
        .verify_with_guard(&anchored, &trusted, &guard)
        .unwrap();

    let exported = serde_json::to_vec(&anchored).unwrap();
    let imported: arkhe_network::AnchoredNetworkBundle = serde_json::from_slice(&exported).unwrap();
    pipeline
        .verify_with_guard(&imported, &trusted, &guard)
        .unwrap();
}

#[cfg(feature = "synthetic-adapters")]
#[test]
fn optional_attestation_anchors_without_hardware() {
    let guard = ProductionGuard::synthetic_test_only();
    let pipeline = NetworkPipeline {
        require_attestation: RequireAttestation::Optional,
    };
    let bundle = NetworkBundle {
        receipt: gensyn_receipt(&guard),
        distribution: None,
        attestation: AttestationVerdict::Unsupported,
    };
    let mut mmr = Mmr::new();
    let anchored = pipeline
        .compose_with_guard(bundle, None, &mut mmr, &guard)
        .unwrap();
    pipeline
        .verify_with_guard(&anchored, &mmr.checkpoint().unwrap(), &guard)
        .unwrap();
}

#[cfg(feature = "synthetic-adapters")]
#[test]
fn verified_policy_rejects_unsupported_and_tamper_breaks_verify() {
    let guard = ProductionGuard::synthetic_test_only();
    let pipeline = NetworkPipeline {
        require_attestation: RequireAttestation::Verified,
    };
    let bundle = NetworkBundle {
        receipt: gensyn_receipt(&guard),
        distribution: None,
        attestation: AttestationVerdict::Unsupported,
    };
    let mut mmr = Mmr::new();
    assert!(pipeline
        .compose_with_guard(bundle, None, &mut mmr, &guard)
        .is_err());

    let now = 1_780_000_000i64;
    let challenge = NrasChallenge {
        nonce: [4u8; 32],
        issued_at: now,
        max_age_secs: 300,
    };
    let jwt = mint_jwt(&challenge, now);
    let attestation = NrasAttestationPort::from_jwks_json(JWKS)
        .unwrap()
        .verify(&jwt, &challenge, now);
    let bundle = NetworkBundle {
        receipt: gensyn_receipt(&guard),
        distribution: Some(DistributionObservation {
            sha256: [1; 32],
            blake3: [2; 32],
            candidates_tried: 1,
            publisher: None,
            complete: true,
        }),
        attestation,
    };
    let hardware = HardwareAttestation {
        nras_jwt: Some(jwt),
        ppcie_report: None,
        nonce: challenge.nonce,
        gpu_measurement: None,
    };
    let anchored = pipeline
        .compose_with_guard(bundle, Some(hardware), &mut mmr, &guard)
        .unwrap();
    let trusted = mmr.checkpoint().unwrap();

    let mut tampered = anchored.clone();
    tampered.bundle.distribution.as_mut().unwrap().blake3[0] ^= 1;
    assert!(pipeline
        .verify_with_guard(&tampered, &trusted, &guard)
        .is_err());

    let mut tampered = anchored.clone();
    tampered.proof.attested.receipt.payload[0] ^= 1;
    assert!(pipeline
        .verify_with_guard(&tampered, &trusted, &guard)
        .is_err());
}

#[test]
fn incomplete_distribution_observation_is_recorded() {
    let obs = DistributionObservation::incomplete(
        ExpectedDigests {
            sha256: [9; 32],
            blake3: [8; 32],
        },
        3,
        Some("publisher".into()),
    );
    assert!(!obs.complete);
    assert!(obs.validate_structure());
}
