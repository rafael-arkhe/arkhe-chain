//! AID conformance vectors V01, V03 and V04: the basic cases of a transition.
//!
//! The three are the same two snapshots the V06 vector freezes, presented
//! differently. The `aid` values must match V06's byte for byte — asserted
//! here, because that is what makes the vector files mutually auditable rather
//! than four unrelated fixtures.

use arkhe_verify_core::aid::{self, DimensionStatus, FailureStage, Profile, TrustRoot, Verdict};
use serde_json::Value;

const V01: &str = include_str!("../../../vectors/aid/V01.json");
const V03: &str = include_str!("../../../vectors/aid/V03.json");
const V04: &str = include_str!("../../../vectors/aid/V04.json");
const V06: &str = include_str!("../../../vectors/aid/V06.json");

fn vector(source: &str) -> Value {
    serde_json::from_str(source).expect("the vector parses")
}

fn run(vector: &Value) -> arkhe_verify_core::aid::VerificationResult {
    aid::verify(
        &serde_json::to_vec(&vector["envelope"]).unwrap(),
        &serde_json::from_value::<TrustRoot>(vector["trust_root"].clone()).unwrap(),
        Profile::ModelOnly,
        vector["verification_time"].as_str().unwrap(),
    )
}

fn verdict_only(expected: &Value) -> Value {
    let mut expected = expected.clone();
    let fields = expected.as_object_mut().unwrap();
    fields.remove("aid");
    fields.remove("payload_canonical_bytes_hex");
    expected
}

#[test]
fn the_frozen_bytes_reproduce_and_agree_with_v06() {
    let v06 = vector(V06);
    let v06_control = &v06["control"]["envelope"];

    for (name, source, v06_aid) in [
        (
            "V01",
            V01,
            v06_control["predecessor"]["aid"].as_str().unwrap(),
        ),
        ("V03", V03, v06_control["aid"].as_str().unwrap()),
        (
            "V04",
            V04,
            v06_control["predecessor"]["aid"].as_str().unwrap(),
        ),
    ] {
        let vector = vector(source);
        let (aid_text, canonical) =
            aid::compute_aid(&serde_json::to_vec(&vector["envelope"]["payload"]).unwrap()).unwrap();
        assert_eq!(
            hex::encode(&canonical),
            vector["expected"]["payload_canonical_bytes_hex"]
                .as_str()
                .unwrap(),
            "{name}: the frozen canonical bytes no longer reproduce"
        );
        assert_eq!(aid_text, vector["envelope"]["aid"].as_str().unwrap());
        assert_eq!(
            aid_text, v06_aid,
            "{name} must be the same snapshot V06 freezes"
        );
    }

    // V04 differs from V01 only in the verifier's policy.
    assert_eq!(vector(V01)["envelope"], vector(V04)["envelope"]);
    assert_ne!(vector(V01)["trust_root"], vector(V04)["trust_root"]);
}

#[test]
fn v01_an_authorized_genesis_passes() {
    let vector = vector(V01);
    assert_eq!(vector["envelope"]["payload"]["previous_aid"], Value::Null);
    assert!(vector["envelope"].get("predecessor").is_none());

    let result = run(&vector);
    assert_eq!(result.verdict, Verdict::Pass, "{:?}", result.reason);
    assert_eq!(result.exit_code, 0);
    // There is no edge to verify, and the signed declaration that there is none
    // is what passes. Whether this is the agent's only genesis is undetermined:
    // a second authorized genesis would pass on its own too.
    assert_eq!(result.dimensions["continuity"], DimensionStatus::Pass);
    assert_eq!(result.to_json(), verdict_only(&vector["expected"]));
}

#[test]
fn v03_a_declared_predecessor_that_is_absent_is_inconclusive() {
    let vector = vector(V03);
    assert!(vector["envelope"]["payload"]["previous_aid"].is_string());
    assert!(vector["envelope"].get("predecessor").is_none());

    let result = run(&vector);
    assert_eq!(result.verdict, Verdict::Inconclusive);
    assert_eq!(result.exit_code, 2);
    // Missing evidence is not a contradiction, so there is no failure stage,
    // and the dimensions that could still be verified were.
    assert_eq!(result.failure_stage, None);
    assert!(matches!(
        result.dimensions["continuity"],
        DimensionStatus::Inconclusive { .. }
    ));
    assert_eq!(result.dimensions["model"], DimensionStatus::Pass);
    assert_eq!(result.dimensions["history"], DimensionStatus::Pass);
    assert_eq!(result.to_json(), verdict_only(&vector["expected"]));
}

#[test]
fn v04_a_key_authorized_for_another_agent_fails() {
    let vector = vector(V04);
    let authorized = vector["trust_root"]["keys"][0]["authorized_agent_ids"][0]
        .as_str()
        .unwrap();
    let declared = vector["envelope"]["payload"]["agent_id"].as_str().unwrap();
    assert_ne!(authorized, declared);

    let result = run(&vector);
    assert_eq!(result.verdict, Verdict::Fail);
    assert_eq!(result.exit_code, 1);
    assert_eq!(
        result.failure_stage,
        Some(FailureStage::Authorization),
        "{:?}",
        result.reason
    );
    assert_eq!(result.to_json(), verdict_only(&vector["expected"]));
}

#[test]
fn v01_and_v04_show_that_authorization_is_not_in_the_bundle() {
    // The same bytes, signed by the same key, verified against two policies:
    // one authorizes the key for this agent and one does not. Nothing in the
    // envelope decides it.
    let v01 = vector(V01);
    let v04 = vector(V04);
    assert_eq!(run(&v01).verdict, Verdict::Pass);
    assert_eq!(run(&v04).verdict, Verdict::Fail);
}

#[test]
fn ml_dsa_65_aid_genesis_verifies_through_pqc_facade_and_rejects_tampering_or_wrong_context() {
    use arkhe_verify_core::pqc::Fips204Context;
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes, Signer as _},
    };

    let mut v01 = vector(V01);
    let aid_text = v01["envelope"]["aid"].as_str().unwrap().to_owned();
    let msg = aid::signed_bytes(&aid_text);

    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x7Au8; 32]);
    let pk_hex = hex::encode(pk.into_bytes());
    let valid_sig = sk
        .try_sign_with_seed(&[0x7Bu8; 32], &msg, Fips204Context::AidV1.as_bytes())
        .expect("sign aid with AidV1");
    let valid_sig_hex = hex::encode(valid_sig);

    v01["envelope"]["signatures"][0]["algorithm"] = Value::String("ML-DSA-65".into());
    v01["envelope"]["signatures"][0]["public_key"] = Value::String(pk_hex.clone());
    v01["envelope"]["signatures"][0]["signature_bytes"] = Value::String(valid_sig_hex);
    v01["trust_root"]["keys"][0]["algorithm"] = Value::String("ML-DSA-65".into());
    v01["trust_root"]["keys"][0]["public_key"] = Value::String(pk_hex);

    // 1. Valid deterministic ML-DSA-65 signature under Fips204Context::AidV1 must PASS.
    let pass = run(&v01);
    assert_eq!(pass.verdict, Verdict::Pass, "{:?}", pass.reason);
    assert_eq!(pass.exit_code, 0);
    assert_eq!(pass.failure_stage, None);
    assert_eq!(pass.dimensions["model"], DimensionStatus::Pass);
    assert_eq!(pass.dimensions["history"], DimensionStatus::Pass);
    assert_eq!(pass.dimensions["continuity"], DimensionStatus::Pass);

    // 2. Tampered ML-DSA-65 signature must fail closed at SignatureVerification.
    let mut bad_sig = valid_sig;
    bad_sig[0] ^= 0x01;
    let mut tampered = v01.clone();
    tampered["envelope"]["signatures"][0]["signature_bytes"] = Value::String(hex::encode(bad_sig));
    let fail = run(&tampered);
    assert_eq!(fail.verdict, Verdict::Fail);
    assert_eq!(fail.exit_code, 1);
    assert_eq!(
        fail.failure_stage,
        Some(FailureStage::SignatureVerification)
    );

    // 3. Mismatched/invalid ML-DSA-65 public key must fail closed at SignatureVerification.
    let bad_pk_hex = hex::encode([0xffu8; fips204::ml_dsa_65::PK_LEN]);
    let mut bad_key = v01.clone();
    bad_key["envelope"]["signatures"][0]["public_key"] = Value::String(bad_pk_hex.clone());
    bad_key["trust_root"]["keys"][0]["public_key"] = Value::String(bad_pk_hex);
    let fail_key = run(&bad_key);
    assert_eq!(fail_key.verdict, Verdict::Fail, "{:?}", fail_key.reason);
    assert_eq!(fail_key.exit_code, 1);
    assert_eq!(
        fail_key.failure_stage,
        Some(FailureStage::SignatureVerification),
        "{:?}",
        fail_key.reason
    );

    // 4. Cross-context signature (AfirV2 instead of AidV1) must fail closed.
    let wrong_ctx_sig = sk
        .try_sign_with_seed(&[0x7Cu8; 32], &msg, Fips204Context::AfirV2.as_bytes())
        .expect("sign aid with wrong context");
    let mut wrong_ctx = v01.clone();
    wrong_ctx["envelope"]["signatures"][0]["signature_bytes"] =
        Value::String(hex::encode(wrong_ctx_sig));
    let fail_ctx = run(&wrong_ctx);
    assert_eq!(fail_ctx.verdict, Verdict::Fail);
    assert_eq!(fail_ctx.exit_code, 1);
    assert_eq!(
        fail_ctx.failure_stage,
        Some(FailureStage::SignatureVerification)
    );

    // 5. Signature generated under the forbidden empty FIPS 204 context (b"") must fail closed.
    let empty_ctx_sig = sk
        .try_sign_with_seed(&[0x7Du8; 32], &msg, b"")
        .expect("sign aid with empty ctx");
    let mut empty_ctx = v01;
    empty_ctx["envelope"]["signatures"][0]["signature_bytes"] =
        Value::String(hex::encode(empty_ctx_sig));
    let fail_empty = run(&empty_ctx);
    assert_eq!(fail_empty.verdict, Verdict::Fail);
    assert_eq!(fail_empty.exit_code, 1);
    assert_eq!(
        fail_empty.failure_stage,
        Some(FailureStage::SignatureVerification),
        "{:?}",
        fail_empty.reason
    );
}

#[test]
fn afir_v2_receipt_verifies_through_shared_pqc_facade() {
    use arkhe_verify_core::afir::{self, AfirError, AfirReceiptV2, AFIR_RECEIPT_VERSION};
    use arkhe_verify_core::pqc::Fips204Context;
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes, Signer as _},
    };

    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x88u8; 32]);
    let pk_bytes = pk.into_bytes().to_vec();
    let mut receipt = AfirReceiptV2 {
        version: AFIR_RECEIPT_VERSION,
        session_id: "sess-aid-basics-01".into(),
        sequence_number: 7,
        timestamp: 1_700_000_042,
        nonce: [0xCD; 16],
        model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into(),
        input_digest: [0x10; 32],
        output_digest: [0x20; 32],
        inference_root: [0x30; 32],
        signer_public_key: pk_bytes.clone(),
        signature: Vec::new(),
    };
    let payload = receipt.compute_signing_payload().unwrap();
    receipt.signature = sk
        .try_sign_with_seed(&[0x89u8; 32], &payload, Fips204Context::AfirV2.as_bytes())
        .unwrap()
        .to_vec();

    assert_eq!(afir::verify(&receipt, &[pk_bytes.as_slice()]), Ok(()));

    let mut wrong_ctx = receipt;
    wrong_ctx.signature = sk
        .try_sign_with_seed(&[0x8Au8; 32], &payload, Fips204Context::AidV1.as_bytes())
        .unwrap()
        .to_vec();
    assert_eq!(
        afir::verify(&wrong_ctx, &[pk_bytes.as_slice()]),
        Err(AfirError::InvalidSignature)
    );
}
