//! Barreira host pura do Provenance Broker v3.1.
//!
//! Isola a verificação de material de chunks (`verify_chunk_material`), a
//! validação estrutural de `CandidateInput` (`validate_candidate_shape`) e o
//! ponto de entrada fail-closed de avaliação e liberação (`evaluate_and_release`).

use super::{
    broker_digest, broker_raw_sha256, canonical_json, decide, verify_ed25519, BrokerHostError,
    HostEvaluation, HostPin, MAX_CHUNK_BYTES, MAX_REPRESENTATION_BYTES, MAX_SOURCE_BYTES,
    PROFILE_V2,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn verify_chunk_material(chunk: &Value, anchors: &Value, profile_id: &str) -> bool {
    let rec = &chunk["record"];
    let proof = &chunk["proof"];
    let (Some(bytes_hex), Some(src_hex), Some(repr_hex)) = (
        chunk["bytes_hex"].as_str(),
        chunk["source_bytes_hex"].as_str(),
        chunk["representation_hex"].as_str(),
    ) else {
        return false;
    };
    let (Ok(raw), Ok(source), Ok(representation)) = (
        hex::decode(bytes_hex),
        hex::decode(src_hex),
        hex::decode(repr_hex),
    ) else {
        return false;
    };
    if raw.len() > MAX_CHUNK_BYTES
        || source.len() > MAX_SOURCE_BYTES
        || representation.len() > MAX_REPRESENTATION_BYTES
    {
        return false;
    }
    let pos = &rec["text_position"];
    let (Some(offset), Some(length)) = (pos["offset"].as_u64(), pos["length"].as_u64()) else {
        return false;
    };
    let Some(end_u64) = offset.checked_add(length) else {
        return false;
    };
    let (Ok(start), Ok(end)) = (usize::try_from(offset), usize::try_from(end_u64)) else {
        return false;
    };
    if start > end || end > representation.len() {
        return false;
    }
    if std::str::from_utf8(&representation[..start]).is_err()
        || std::str::from_utf8(&representation[start..end]).is_err()
    {
        return false;
    }
    if raw != representation[start..end] || source != representation {
        return false;
    }
    if Some(broker_raw_sha256("CHUNK", &raw).as_str()) != rec["chunk_digest"].as_str()
        || Some(broker_raw_sha256("SOURCE", &source).as_str()) != rec["source_digest"].as_str()
        || Some(broker_raw_sha256("REPRESENTATION", &representation).as_str())
            != pos["repr_digest"].as_str()
    {
        return false;
    }
    let mut rec_preimage = b"AKG:BROKER:RECORD:v1\0".to_vec();
    rec_preimage.extend(canonical_json(rec));
    let rh = blake3::hash(&rec_preimage);
    if Some(rh.to_hex().as_str()) != chunk["record_hash"].as_str()
        || rec["chunk_id"] != chunk["chunk_id"]
    {
        return false;
    }
    if proof["profile_digest"].as_str() != Some(crate::mmr::AKG_MMR_V2_PROFILE_DIGEST_HEX) {
        return false;
    }
    let (Some(count), Some(leaf_index)) =
        (proof["leaf_count"].as_u64(), proof["leaf_index"].as_u64())
    else {
        return false;
    };
    let allowed = if profile_id == PROFILE_V2 {
        matches!(count, 1 | 2)
    } else {
        count == 2
    };
    if !allowed || leaf_index >= count || Some(count) != anchors["leaf_count"].as_u64() {
        return false;
    }
    let Some(steps) = proof["steps"].as_array() else {
        return false;
    };
    if steps.len() as u64 != count - 1 {
        return false;
    }
    let mut leaf_preimage = vec![0u8];
    leaf_preimage.extend_from_slice(rh.as_bytes());
    let leaf = blake3::hash(&leaf_preimage);
    if count == 1 {
        return Some(leaf.to_hex().as_str()) == anchors["root"].as_str();
    }
    let step = &steps[0];
    let expected_dir = if leaf_index == 0 { "right" } else { "left" };
    if step["kind"].as_str() != Some("node") || step["direction"].as_str() != Some(expected_dir) {
        return false;
    }
    let Some(sibling_hex) = step["hash"].as_str() else {
        return false;
    };
    let Ok(sibling) = hex::decode(sibling_hex) else {
        return false;
    };
    if sibling.len() != 32 {
        return false;
    }
    let mut node_preimage = vec![1u8];
    if expected_dir == "right" {
        node_preimage.extend_from_slice(leaf.as_bytes());
        node_preimage.extend_from_slice(&sibling);
    } else {
        node_preimage.extend_from_slice(&sibling);
        node_preimage.extend_from_slice(leaf.as_bytes());
    }
    let root = blake3::hash(&node_preimage);
    Some(root.to_hex().as_str()) == anchors["root"].as_str()
}

/// Validates minimal closed shape of untrusted `CandidateInput`.
fn validate_candidate_shape(candidate: &Value) -> Result<(), BrokerHostError> {
    let Some(obj) = candidate.as_object() else {
        return Err(BrokerHostError::InvalidCandidate(
            "candidate must be an object",
        ));
    };
    if obj.len() != 3
        || !obj.contains_key("candidate_id")
        || !obj.contains_key("claim")
        || !obj.contains_key("query")
    {
        return Err(BrokerHostError::InvalidCandidate(
            "unexpected or missing candidate keys",
        ));
    }
    if candidate["candidate_id"].as_str().is_none_or(str::is_empty) {
        return Err(BrokerHostError::InvalidCandidate("empty candidate_id"));
    }
    let Some(claim) = candidate["claim"].as_object() else {
        return Err(BrokerHostError::InvalidCandidate("claim must be an object"));
    };
    for key in [
        "subject",
        "predicate",
        "object",
        "polarity",
        "modality",
        "qualifiers",
    ] {
        if !claim.contains_key(key) {
            return Err(BrokerHostError::InvalidCandidate("missing claim field"));
        }
    }
    if claim.len() != 6 || !claim["qualifiers"].is_array() {
        return Err(BrokerHostError::InvalidCandidate("invalid claim structure"));
    }
    let Some(query) = candidate["query"].as_object() else {
        return Err(BrokerHostError::InvalidCandidate("query must be an object"));
    };
    if !matches!(
        query.get("purpose").and_then(Value::as_str),
        Some("Analysis" | "Assertion")
    ) {
        return Err(BrokerHostError::InvalidCandidate("invalid query purpose"));
    }
    if query
        .keys()
        .any(|k| k != "purpose" && k != "historical_req")
    {
        return Err(BrokerHostError::InvalidCandidate("unexpected query field"));
    }
    if let Some(hist) = query.get("historical_req") {
        let Some(hobj) = hist.as_object() else {
            return Err(BrokerHostError::InvalidCandidate(
                "historical_req must be an object",
            ));
        };
        if hobj.len() != 1
            || hobj
                .get("requested_instant")
                .and_then(Value::as_u64)
                .is_none()
        {
            return Err(BrokerHostError::InvalidCandidate("invalid historical_req"));
        }
    }
    Ok(())
}

/// Full material verification + pure policy evaluation + delivery payload barrier,
/// mirroring `FrozenHost.evaluate_and_release` in `scripts/provenance_broker_host.py`.
pub fn evaluate_and_release(
    trusted_context: &Value,
    pin: &HostPin,
    candidate: &Value,
) -> Result<HostEvaluation, BrokerHostError> {
    validate_candidate_shape(candidate)?;
    let mut data = trusted_context.clone();
    if candidate["candidate_id"] != data["candidate"]["candidate_id"] {
        return Err(BrokerHostError::UnknownCandidateId);
    }
    data["candidate"] = candidate.clone();

    if Some(broker_digest("POLICY", &data["policy"]).as_str()) != data["policy_digest"].as_str() {
        return Err(BrokerHostError::PolicyBindingInvalid);
    }
    if data["anchors"]["key_id"].as_str() != Some(pin.authority.as_str())
        || data["anchors"]["public_key_hex"].as_str() != Some(pin.public_key_hex.as_str())
    {
        return Err(BrokerHostError::AnchorKeyNotPinned);
    }

    for (field, kind) in [("bundle", "BUNDLE"), ("semantic", "SEMANTIC")] {
        let env = &data["observations"][field];
        if env["key_id"].as_str() != Some(pin.authority.as_str()) {
            return Err(BrokerHostError::UntrustedObservationIssuer);
        }
        let mut preimage = format!("ARKHE:BROKER:SIGN:{kind}:v1\0").into_bytes();
        preimage.extend(canonical_json(&env["body"]));
        let sig_hex = env["signature_hex"].as_str().unwrap_or("");
        if !verify_ed25519(&pin.public_key_hex, sig_hex, &preimage) {
            return Err(BrokerHostError::InvalidObservationSignature);
        }
    }

    let body = &data["observations"]["bundle"]["body"];
    let mut state_preimage = b"AKG:BROKER:STATE:v1\0".to_vec();
    state_preimage.extend(canonical_json(body));
    let state_hash = blake3::hash(&state_preimage);
    let mut state_leaf_preimage = vec![0u8];
    state_leaf_preimage.extend_from_slice(state_hash.as_bytes());
    let state_root = blake3::hash(&state_leaf_preimage);
    if Some(state_hash.to_hex().as_str()) != data["anchors"]["state_record_hash"].as_str()
        || Some(state_root.to_hex().as_str()) != data["anchors"]["state_root"].as_str()
        || data["anchors"]["state_proof"]
            != json!({ "leaf_count": 1, "leaf_index": 0, "steps": [] })
    {
        return Err(BrokerHostError::StateCheckpointInvalid);
    }

    if body["subject"] != data["session"]["principal"] {
        return Err(BrokerHostError::SessionSubjectMismatch);
    }

    let expected_resources: BTreeSet<&str> = body["resources"]
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let chunk_resources: BTreeSet<&str> = data["chunks"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|c| c["chunk_id"].as_str()).collect())
        .unwrap_or_default();
    if expected_resources != chunk_resources {
        return Err(BrokerHostError::ResourceSetMismatch);
    }

    let profile_id = data["policy"]["profile_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let anchors = data["anchors"].clone();
    let mut any_invalid = false;
    if let Some(chunks) = data["chunks"].as_array_mut() {
        for c in chunks {
            if !verify_chunk_material(c, &anchors, &profile_id) {
                c["per_chunk"]["integrity"] = json!("Invalid");
                any_invalid = true;
            }
        }
    }
    if any_invalid {
        data["observations"]["integrity"] = json!("Invalid");
    }

    let result = decide(&data);
    let agent_payload = if result["delivery"]["outcome"].as_str() == Some("Release") {
        result["released_payload"].clone()
    } else {
        json!({
            "chunks": [],
            "claim_status": "Omitted",
            "restrictions": [],
        })
    };

    Ok(HostEvaluation {
        host_audit: result,
        agent_payload,
    })
}
