use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
fn fail_closed_getrandom(_dest: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(fail_closed_getrandom);

/// Native-host ABI for the same policy verifier used by the browser binding.
/// Context is authoritative host input, not part of the agent's request.
fn policy_check_bytes(request: &[u8], context: &[u8]) -> i32 {
    if request.len() > 1_048_576 || context.len() > 65_536 {
        return -1;
    }
    let Ok(request) = serde_json::from_slice(request) else {
        return -1;
    };
    let Ok(context) = serde_json::from_slice(context) else {
        return -1;
    };
    i32::from(arkhe_verify_core::policy::evaluate(&request, &context).is_ok())
}

#[wasm_bindgen]
pub fn verify_policy_request(request_json: &str, trusted_context_json: &str) -> i32 {
    policy_check_bytes(request_json.as_bytes(), trusted_context_json.as_bytes())
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn arkhe_policy_alloc(length: u32) -> u32 {
    if length == 0 || length > 1_048_576 {
        return 0;
    }
    Box::into_raw(vec![0u8; length as usize].into_boxed_slice()) as *mut u8 as u32
}

/// # Safety
/// Pointer/length must identify a still-live buffer returned by arkhe_policy_alloc.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_policy_free(pointer: u32, length: u32) {
    if pointer != 0 {
        let slice = std::ptr::slice_from_raw_parts_mut(pointer as *mut u8, length as usize);
        drop(unsafe { Box::from_raw(slice) });
    }
}

/// # Safety
/// Both pointer/length pairs must identify live guest allocations of those lengths.
/// The native trusted loader owns these allocations and writes the context itself.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_policy_check(
    request: u32,
    request_len: u32,
    context: u32,
    context_len: u32,
) -> i32 {
    if request == 0 || context == 0 || request_len > 1_048_576 || context_len > 65_536 {
        return -1;
    }
    let request = unsafe { std::slice::from_raw_parts(request as *const u8, request_len as usize) };
    let context = unsafe { std::slice::from_raw_parts(context as *const u8, context_len as usize) };
    policy_check_bytes(request, context)
}

/// Offline cryptographic/claims check for the Arkhe Ed25519 ID-JAG profile.
/// The caller must supply trusted key/issuer/audience/client, current time and enforce
/// live registration revocation and replay separately. This function grants no authority.
#[wasm_bindgen]
pub fn verify_auth_assertion(
    token: &str,
    public_key_hex: &str,
    issuer: &str,
    kid: &str,
    audience: &str,
    client_id: &str,
    now: i64,
) -> Result<String, JsValue> {
    use arkhe_auth_md::token::{verify, TokenState, Trust, ID_JAG};
    let fail = |message: &str| JsValue::from_str(message);
    let bytes: [u8; 32] = hex::decode(public_key_hex)
        .map_err(|_| fail("invalid public key"))?
        .try_into()
        .map_err(|_| fail("invalid public key length"))?;
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| fail("invalid public key"))?;
    let trust = Trust {
        issuer: issuer.into(),
        kid: kid.into(),
        key,
        audience: audience.into(),
        client_id: client_id.into(),
        max_lifetime: 600,
        max_auth_age: 3600,
    };
    let verified = verify(token, ID_JAG, &trust, now, &[], &mut TokenState::default())
        .map_err(|e| fail(&e.to_string()))?;
    Ok(verified.digest().to_hex())
}

#[wasm_bindgen]
pub fn blake3_hex(input: &[u8]) -> String {
    hex::encode(arkhe_verify_core::hash::blake3_256(input))
}

#[wasm_bindgen]
pub fn canonicalize_gguf_json(json: &str) -> Result<String, JsValue> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let bytes = arkhe_verify_core::gguf::canonical::canonicalize_metadata(&v)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(hex::encode(bytes))
}

#[wasm_bindgen]
pub fn canonicalize_c2pa_json(json: &str) -> Result<String, JsValue> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let bytes = arkhe_verify_core::c2pa::claim::canonicalize_claim_v2(&v)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(hex::encode(bytes))
}

/// Build the exact hex payload an Arkhe C2PA claim signer must sign. This only
/// prepares bytes; it does not sign, authenticate the signer or grant authority.
#[wasm_bindgen]
pub fn c2pa_claim_signing_payload(
    claim_json: &str,
    kid: &str,
    issuer: &str,
    alg: &str,
) -> Result<String, JsValue> {
    let claim: serde_json::Value =
        serde_json::from_str(claim_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let payload = arkhe_verify_core::c2pa::signature::signing_payload(&claim, kid, issuer, alg)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(hex::encode(payload))
}

/// Verify an Arkhe C2PA claim signature against pinned Ed25519 or ML-DSA-65 trust roots.
/// Standard C2PA/COSE validation, trust-root provenance and signer intent are
/// explicitly not performed by this profile.
#[wasm_bindgen]
pub fn verify_c2pa_claim_signature(
    envelope_json: &str,
    trust_roots_json: &str,
) -> Result<String, JsValue> {
    let result = arkhe_verify_core::c2pa::signature::verify(envelope_json, trust_roots_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&result).map_err(|e| JsValue::from_str(&e.to_string()))
}

fn verify_ml_dsa_65_inner(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
    fips204_context_hex: &str,
) -> Result<bool, String> {
    let sig = hex::decode(signature_hex).map_err(|_| "invalid signature_hex".to_string())?;
    let pk = hex::decode(public_key_hex).map_err(|_| "invalid public_key_hex".to_string())?;
    let ctx =
        hex::decode(fips204_context_hex).map_err(|_| "invalid fips204_context_hex".to_string())?;
    match arkhe_verify_primitives::signature::verify_ml_dsa_65_with_context_bytes(
        message, &sig, &pk, &ctx,
    ) {
        Ok(()) => Ok(true),
        Err(arkhe_verify_primitives::signature::SignatureError::InvalidSignature) => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// Verifica uma assinatura ML-DSA-65 (FIPS 204) localmente via `arkhe-verify-primitives`,
/// exigindo um contexto FIPS 204 registrado em `Fips204Context::ALL` e não vazio codificado em hex (rejeita `&[]` fail-closed).
/// O pacote WASM canônico é `arkhe/safe-core-monorepo/crates/arkhe-verify-wasm`.
#[wasm_bindgen]
pub fn verify_ml_dsa_65(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
    fips204_context_hex: &str,
) -> Result<bool, JsValue> {
    verify_ml_dsa_65_inner(message, signature_hex, public_key_hex, fips204_context_hex)
        .map_err(|e| JsValue::from_str(&e))
}

/// Verifica uma prova de inclusão `AKG-MMR-v2` (BLAKE3) offline via `arkhe-mmr`
/// (aposentando o formato legado `ProofStep` v1).
#[wasm_bindgen]
pub fn verify_mmr(
    leaf: &[u8],
    leaf_count: u32,
    proof_json: &str,
    root: &[u8],
) -> Result<bool, JsValue> {
    let proof: arkhe_mmr::InclusionProof =
        serde_json::from_str(proof_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    if proof.total_leaves != u64::from(leaf_count) {
        return Ok(false);
    }
    let leaf: [u8; 32] = leaf
        .try_into()
        .map_err(|_| JsValue::from_str("leaf must be 32 bytes"))?;
    let root: [u8; 32] = root
        .try_into()
        .map_err(|_| JsValue::from_str("root must be 32 bytes"))?;
    Ok(arkhe_mmr::verify_inclusion_proof(&leaf, &proof, &root))
}
/// Synthetic CIN-like evidence only. Does not verify government identity or anchoring.
#[wasm_bindgen]
pub fn verify_gov_synthetic(
    credential: &[u8],
    bundle_json: &str,
    trusted_key_hex: &str,
) -> Result<bool, JsValue> {
    if bundle_json.len() > 16384 {
        return Err(JsValue::from_str("bundle too large"));
    }
    let bundle: arkhe_verify_core::gov::Bundle =
        serde_json::from_str(bundle_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let key: [u8; 32] = hex::decode(trusted_key_hex)
        .map_err(|_| JsValue::from_str("invalid trust key"))?
        .try_into()
        .map_err(|_| JsValue::from_str("invalid trust key length"))?;
    arkhe_verify_core::gov::verify(credential, &bundle, &key)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}
/// Checks a synthetic lifecycle receipt against explicit host trust, time and challenge.
/// Does not validate native CIN/CMS signatures or fetch OCSP/CRLs.
#[wasm_bindgen]
pub fn verify_gov_lifecycle(
    receipt_json: &str,
    trust_json: &str,
    context_json: &str,
) -> Result<bool, JsValue> {
    if receipt_json.len() > 16384 || trust_json.len() > 4096 || context_json.len() > 4096 {
        return Err(JsValue::from_str("lifecycle input too large"));
    }
    let fail = |_| JsValue::from_str("invalid lifecycle JSON");
    let receipt = serde_json::from_str(receipt_json).map_err(fail)?;
    let trust = serde_json::from_str(trust_json).map_err(fail)?;
    let context = serde_json::from_str(context_json).map_err(fail)?;
    arkhe_verify_core::gov_lifecycle::verify(&receipt, &trust, &context)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_ml_dsa_65_rejects_empty_and_unregistered_contexts() {
        let dummy_sig = "00".repeat(arkhe_verify_primitives::ML_DSA_65_SIGNATURE_LEN);
        let dummy_pk = "00".repeat(arkhe_verify_primitives::ML_DSA_65_PUBLIC_KEY_LEN);

        let empty_err = verify_ml_dsa_65_inner(b"payload", &dummy_sig, &dummy_pk, "")
            .expect_err("empty context must fail closed");
        assert!(
            empty_err.contains("unregistered FIPS 204 domain context"),
            "unexpected error for empty context: {empty_err}"
        );

        let unknown_hex = hex::encode(b"arkhe-unregistered-context");
        let unknown_err = verify_ml_dsa_65_inner(b"payload", &dummy_sig, &dummy_pk, &unknown_hex)
            .expect_err("unregistered context must fail closed");
        assert!(
            unknown_err.contains("unregistered FIPS 204 domain context"),
            "unexpected error for unregistered context: {unknown_err}"
        );
    }
}
