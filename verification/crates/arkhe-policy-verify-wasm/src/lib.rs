pub mod p9_spt_txn;

#[cfg(feature = "js-bindings")]
use wasm_bindgen::prelude::*;

#[cfg(all(target_arch = "wasm32", feature = "js-bindings"))]
fn fail_closed_getrandom(_dest: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(all(target_arch = "wasm32", feature = "js-bindings"))]
getrandom::register_custom_getrandom!(fail_closed_getrandom);

/// Native-host ABI for the same policy verifier used by the browser binding.
/// Context is authoritative host input, not part of the agent's request.
#[cfg(feature = "js-bindings")]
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

#[cfg(feature = "js-bindings")]
#[wasm_bindgen]
pub fn verify_policy_request(request_json: &str, trusted_context_json: &str) -> i32 {
    policy_check_bytes(request_json.as_bytes(), trusted_context_json.as_bytes())
}

/// Versão ABI do verificador P9 (`SPT-Txn`) para execução zero-import via `wasmi`.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn arkhe_policy_p9_abi_version() -> u64 {
    p9_spt_txn::P9_ABI_VERSION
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
/// `policy_ptr`/`policy_len` e `out_ptr`/`out_cap` devem apontar para buffers válidos
/// alocados via `arkhe_policy_alloc`. Retorna `64` (bytes gravados) ou código negativo em erro.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_policy_p9_policy_digest(
    policy_ptr: u32,
    policy_len: u32,
    out_ptr: u32,
    out_cap: u32,
) -> i32 {
    if policy_ptr == 0
        || out_ptr == 0
        || policy_len as usize > p9_spt_txn::MAX_P9_INPUT_BYTES
        || out_cap < 64
    {
        return -1;
    }
    let policy_bytes =
        unsafe { std::slice::from_raw_parts(policy_ptr as *const u8, policy_len as usize) };
    let Ok(digest) = p9_spt_txn::compute_policy_digest_bytes(policy_bytes) else {
        return -3;
    };
    let digest_bytes = digest.as_bytes();
    if digest_bytes.len() > out_cap as usize {
        return -2;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(out_ptr as *mut u8, digest_bytes.len()) };
    out.copy_from_slice(digest_bytes);
    digest_bytes.len() as i32
}

/// Avalia a política P9 e serializa `P9EvaluationOutcome` (com recibo `SPT-Txn` em `ALLOW`)
/// no buffer de saída do host. Retorna o comprimento gravado (> 0) ou código negativo em erro ABI.
///
/// # Safety
/// Todos os ponteiros/comprimentos devem identificar alocações válidas obtidas via `arkhe_policy_alloc`.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_policy_p9_eval_spt_txn(
    req_ptr: u32,
    req_len: u32,
    ctx_ptr: u32,
    ctx_len: u32,
    out_ptr: u32,
    out_cap: u32,
) -> i32 {
    if req_ptr == 0
        || ctx_ptr == 0
        || out_ptr == 0
        || out_cap == 0
        || req_len as usize > p9_spt_txn::MAX_P9_INPUT_BYTES
        || ctx_len as usize > p9_spt_txn::MAX_P9_INPUT_BYTES
    {
        return -1;
    }
    let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr as *const u8, req_len as usize) };
    let ctx_bytes = unsafe { std::slice::from_raw_parts(ctx_ptr as *const u8, ctx_len as usize) };
    let outcome = p9_spt_txn::evaluate_p9_bytes(req_bytes, ctx_bytes);
    let Ok(serialized) = serde_json::to_vec(&outcome) else {
        return -3;
    };
    if serialized.len() > out_cap as usize || serialized.len() > i32::MAX as usize {
        return -2;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(out_ptr as *mut u8, serialized.len()) };
    out.copy_from_slice(&serialized);
    serialized.len() as i32
}

/// Verifica um recibo `SPT-Txn` contra requisição e contexto P9.
/// Retorna `1` se válido, `0` se inválido/rejeitado e código negativo em erro ABI/entrada malformada.
///
/// # Safety
/// Todos os ponteiros/comprimentos devem identificar alocações válidas obtidas via `arkhe_policy_alloc`.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_policy_p9_verify_spt_txn(
    receipt_ptr: u32,
    receipt_len: u32,
    req_ptr: u32,
    req_len: u32,
    ctx_ptr: u32,
    ctx_len: u32,
) -> i32 {
    if receipt_ptr == 0
        || req_ptr == 0
        || ctx_ptr == 0
        || receipt_len as usize > p9_spt_txn::MAX_P9_INPUT_BYTES
        || req_len as usize > p9_spt_txn::MAX_P9_INPUT_BYTES
        || ctx_len as usize > p9_spt_txn::MAX_P9_INPUT_BYTES
    {
        return -1;
    }
    let receipt_bytes =
        unsafe { std::slice::from_raw_parts(receipt_ptr as *const u8, receipt_len as usize) };
    let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr as *const u8, req_len as usize) };
    let ctx_bytes = unsafe { std::slice::from_raw_parts(ctx_ptr as *const u8, ctx_len as usize) };
    match p9_spt_txn::verify_spt_txn_receipt_bytes(receipt_bytes, req_bytes, ctx_bytes) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => -3,
    }
}

/// # Safety
/// Both pointer/length pairs must identify live guest allocations of those lengths.
/// The native trusted loader owns these allocations and writes the context itself.
#[cfg(all(target_arch = "wasm32", feature = "js-bindings"))]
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

#[cfg(feature = "js-bindings")]
#[wasm_bindgen]
pub fn compute_p9_policy_digest(policy_json: &str) -> Result<String, JsValue> {
    p9_spt_txn::compute_policy_digest_bytes(policy_json.as_bytes()).map_err(JsValue::from_str)
}

#[cfg(feature = "js-bindings")]
#[wasm_bindgen]
pub fn evaluate_p9_spt_txn(
    request_json: &str,
    trusted_context_json: &str,
) -> Result<String, JsValue> {
    let outcome =
        p9_spt_txn::evaluate_p9_bytes(request_json.as_bytes(), trusted_context_json.as_bytes());
    serde_json::to_string(&outcome).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(feature = "js-bindings")]
#[wasm_bindgen]
pub fn verify_p9_spt_txn_receipt(
    receipt_json: &str,
    request_json: &str,
    trusted_context_json: &str,
) -> Result<bool, JsValue> {
    p9_spt_txn::verify_spt_txn_receipt_bytes(
        receipt_json.as_bytes(),
        request_json.as_bytes(),
        trusted_context_json.as_bytes(),
    )
    .map_err(JsValue::from_str)
}

#[cfg(feature = "js-bindings")]
mod js_bindings_legacy {
    use super::*;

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
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| fail("invalid public key"))?;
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

    pub(super) fn canonicalize_gguf_json_inner(json: &str) -> Result<String, String> {
        let v =
            arkhe_verify_core::parse_json_str_no_duplicate_keys(json).map_err(|e| e.to_string())?;
        let bytes = arkhe_verify_core::gguf::canonical::canonicalize_metadata(&v)
            .map_err(|e| e.to_string())?;
        Ok(hex::encode(bytes))
    }

    #[wasm_bindgen]
    pub fn canonicalize_gguf_json(json: &str) -> Result<String, JsValue> {
        canonicalize_gguf_json_inner(json).map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn canonicalize_c2pa_json_inner(json: &str) -> Result<String, String> {
        let v =
            arkhe_verify_core::parse_json_str_no_duplicate_keys(json).map_err(|e| e.to_string())?;
        let bytes =
            arkhe_verify_core::c2pa::claim::canonicalize_claim_v2(&v).map_err(|e| e.to_string())?;
        Ok(hex::encode(bytes))
    }

    #[wasm_bindgen]
    pub fn canonicalize_c2pa_json(json: &str) -> Result<String, JsValue> {
        canonicalize_c2pa_json_inner(json).map_err(|e| JsValue::from_str(&e))
    }

    pub(super) fn c2pa_claim_signing_payload_inner(
        claim_json: &str,
        kid: &str,
        issuer: &str,
        alg: &str,
    ) -> Result<String, String> {
        let claim = arkhe_verify_core::parse_json_str_no_duplicate_keys(claim_json)
            .map_err(|e| e.to_string())?;
        let payload = arkhe_verify_core::c2pa::signature::signing_payload(&claim, kid, issuer, alg)
            .map_err(|e| e.to_string())?;
        Ok(hex::encode(payload))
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
        c2pa_claim_signing_payload_inner(claim_json, kid, issuer, alg)
            .map_err(|e| JsValue::from_str(&e))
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

    pub(super) fn decode_non_empty_fips204_context(
        fips204_context_hex: &str,
    ) -> Result<Vec<u8>, &'static str> {
        let ctx = hex::decode(fips204_context_hex).map_err(|_| "invalid fips204_context_hex")?;
        if ctx.is_empty() {
            return Err("empty FIPS 204 context is forbidden; provide a registered context");
        }
        Ok(ctx)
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
        let sig =
            hex::decode(signature_hex).map_err(|_| JsValue::from_str("invalid signature_hex"))?;
        let pk =
            hex::decode(public_key_hex).map_err(|_| JsValue::from_str("invalid public_key_hex"))?;
        let ctx =
            decode_non_empty_fips204_context(fips204_context_hex).map_err(JsValue::from_str)?;
        match arkhe_verify_primitives::ml_dsa_65::verify_ml_dsa_65(message, &sig, &pk, &ctx) {
            Ok(()) => Ok(true),
            Err(arkhe_verify_primitives::ml_dsa_65::MlDsa65Error::InvalidSignature) => Ok(false),
            Err(e) => Err(JsValue::from_str(&e.to_string())),
        }
    }

    pub(super) fn verify_mmr_inner(
        leaf: &[u8],
        proof_json: &str,
        root: &[u8],
    ) -> Result<bool, String> {
        if proof_json.len() > 65_536 {
            return Err("MMR proof JSON too large".to_string());
        }
        let proof: arkhe_verify_core::mmr::InclusionProof =
            serde_json::from_str(proof_json).map_err(|e| e.to_string())?;
        let root: [u8; 32] = root
            .try_into()
            .map_err(|_| "root must be 32 bytes".to_string())?;
        match arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(leaf, &proof, &root) {
            Ok(()) => Ok(true),
            Err(arkhe_verify_core::mmr::MmrError::RootMismatch) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Verify an `AKG-MMR-v2` BLAKE3 MMR inclusion proof offline; anchoring transport is not an authority.
    #[wasm_bindgen]
    pub fn verify_mmr(leaf: &[u8], proof_json: &str, root: &[u8]) -> Result<bool, JsValue> {
        verify_mmr_inner(leaf, proof_json, root).map_err(|e| JsValue::from_str(&e))
    }

    /// Verify an `AKG-MMR-v2` M-to-N consistency proof offline.
    #[wasm_bindgen]
    pub fn verify_mmr_consistency_v2(
        old_root: &[u8],
        new_root: &[u8],
        proof_json: &str,
    ) -> Result<bool, JsValue> {
        if proof_json.len() > 65_536 {
            return Err(JsValue::from_str("MMR consistency proof JSON too large"));
        }
        let old_root: [u8; 32] = old_root
            .try_into()
            .map_err(|_| JsValue::from_str("old_root must be 32 bytes"))?;
        let new_root: [u8; 32] = new_root
            .try_into()
            .map_err(|_| JsValue::from_str("new_root must be 32 bytes"))?;
        let proof: arkhe_verify_core::mmr::ConsistencyProof =
            serde_json::from_str(proof_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
        match arkhe_verify_core::mmr::verify_consistency_proof_checked(&old_root, &new_root, &proof)
        {
            Ok(()) => Ok(true),
            Err(arkhe_verify_core::mmr::MmrError::RootMismatch) => Ok(false),
            Err(e) => Err(JsValue::from_str(&e.to_string())),
        }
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
}

#[cfg(feature = "js-bindings")]
pub use js_bindings_legacy::{
    blake3_hex, c2pa_claim_signing_payload, canonicalize_c2pa_json, canonicalize_gguf_json,
    verify_auth_assertion, verify_c2pa_claim_signature, verify_gov_lifecycle, verify_gov_synthetic,
    verify_ml_dsa_65, verify_mmr, verify_mmr_consistency_v2,
};

#[cfg(all(test, feature = "js-bindings"))]
mod tests {
    use super::js_bindings_legacy::{
        c2pa_claim_signing_payload_inner, canonicalize_c2pa_json_inner,
        canonicalize_gguf_json_inner, decode_non_empty_fips204_context, verify_mmr_inner,
    };

    #[test]
    fn verify_mmr_accepts_akg_mmr_v2_and_rejects_v1_fail_closed() {
        let mut mmr = arkhe_verify_core::mmr::Mmr::new();
        let leaves: Vec<[u8; 32]> = (1u8..=5)
            .map(|i| {
                let mut l = [0u8; 32];
                l[31] = i;
                mmr.append(l);
                l
            })
            .collect();
        let root = mmr.root();
        let proof = mmr.generate_proof(2).expect("proof");
        let proof_json = serde_json::to_string(&proof).expect("serialize");

        assert_eq!(verify_mmr_inner(&leaves[2], &proof_json, &root), Ok(true));

        let mut bad_root = root;
        bad_root[0] ^= 0xff;
        assert_eq!(
            verify_mmr_inner(&leaves[2], &proof_json, &bad_root),
            Ok(false)
        );

        let zero = [0u8; 32];
        let v1_json = serde_json::json!([
            {"kind": "node", "direction": "left", "hash": zero}
        ])
        .to_string();
        assert!(verify_mmr_inner(&leaves[2], &v1_json, &root).is_err());
    }

    #[test]
    fn rejects_empty_fips204_context_hex() {
        assert_eq!(
            decode_non_empty_fips204_context(""),
            Err("empty FIPS 204 context is forbidden; provide a registered context")
        );
    }

    #[test]
    fn accepts_non_empty_fips204_context_hex() {
        assert_eq!(
            decode_non_empty_fips204_context("61726b68652d616669722d7632"),
            Ok(b"arkhe-afir-v2".to_vec())
        );
    }

    #[test]
    fn canonicalize_gguf_json_rejects_duplicate_keys() {
        let err = canonicalize_gguf_json_inner(r#"{"a":1,"a":2}"#)
            .expect_err("canonicalize_gguf_json deve rejeitar chave duplicada na raiz");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em GGUF raiz, obtido: {err}"
        );

        let err_nested = canonicalize_gguf_json_inner(
            r#"{"general.architecture":"llama","nested":{"a":1,"a":2}}"#,
        )
        .expect_err("canonicalize_gguf_json deve rejeitar chave duplicada aninhada");
        assert!(
            err_nested.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em GGUF aninhado, obtido: {err_nested}"
        );
    }

    #[test]
    fn canonicalize_c2pa_json_rejects_duplicate_keys() {
        let dup_root = r#"{"instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"Ed25519","alg":"sha256"}"#;
        let err = canonicalize_c2pa_json_inner(dup_root)
            .expect_err("canonicalize_c2pa_json deve rejeitar chave duplicada na raiz");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em C2PA raiz, obtido: {err}"
        );

        let dup_nested = r#"{"instanceID":"urn:uuid:1","claim_generator_info":[{"name":"a","name":"b"}],"signature":"sig","created_assertions":[],"alg":"sha256"}"#;
        let err_nested = canonicalize_c2pa_json_inner(dup_nested)
            .expect_err("canonicalize_c2pa_json deve rejeitar chave duplicada aninhada");
        assert!(
            err_nested.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em C2PA aninhado, obtido: {err_nested}"
        );
    }

    #[test]
    fn c2pa_claim_signing_payload_rejects_duplicate_keys() {
        let dup_root = r#"{"issuer":"A","issuer":"B","instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"sha256"}"#;
        let err = c2pa_claim_signing_payload_inner(dup_root, "kid-1", "arkhe-test", "Ed25519")
            .expect_err("c2pa_claim_signing_payload deve rejeitar chave duplicada na raiz");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em c2pa_claim_signing_payload raiz, obtido: {err}"
        );

        let dup_nested = r#"{"instanceID":"urn:uuid:1","claim_generator_info":[{"issuer":"A","issuer":"B"}],"signature":"sig","created_assertions":[],"alg":"sha256"}"#;
        let err_nested =
            c2pa_claim_signing_payload_inner(dup_nested, "kid-1", "arkhe-test", "Ed25519")
                .expect_err("c2pa_claim_signing_payload deve rejeitar chave duplicada aninhada");
        assert!(
            err_nested.contains("duplicate JSON object key"),
            "esperava erro de chave duplicada em c2pa_claim_signing_payload aninhado, obtido: {err_nested}"
        );
    }

    #[test]
    fn canonicalizers_and_signing_payload_produce_deterministic_hex_for_valid_json() {
        let gguf_a = canonicalize_gguf_json_inner(r#"{"b":2,"a":1}"#).expect("gguf válido a");
        let gguf_b = canonicalize_gguf_json_inner(r#"{"a":1,"b":2}"#).expect("gguf válido b");
        assert!(!gguf_a.is_empty());
        assert_eq!(gguf_a, gguf_b);
        assert!(hex::decode(&gguf_a).is_ok());

        let c2pa_a = canonicalize_c2pa_json_inner(
            r#"{"alg":"sha256","created_assertions":[],"signature":"sig","claim_generator_info":[],"instanceID":"urn:uuid:1"}"#,
        )
        .expect("c2pa válido a");
        let c2pa_b = canonicalize_c2pa_json_inner(
            r#"{"instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"sha256"}"#,
        )
        .expect("c2pa válido b");
        assert!(!c2pa_a.is_empty());
        assert_eq!(c2pa_a, c2pa_b);
        assert!(hex::decode(&c2pa_a).is_ok());

        let payload_a = c2pa_claim_signing_payload_inner(
            r#"{"alg":"sha256","created_assertions":[],"signature":"sig","claim_generator_info":[],"instanceID":"urn:uuid:1"}"#,
            "kid-1",
            "arkhe-test",
            "Ed25519",
        )
        .expect("payload válido a");
        let payload_b = c2pa_claim_signing_payload_inner(
            r#"{"instanceID":"urn:uuid:1","claim_generator_info":[],"signature":"sig","created_assertions":[],"alg":"sha256"}"#,
            "kid-1",
            "arkhe-test",
            "Ed25519",
        )
        .expect("payload válido b");
        assert!(!payload_a.is_empty());
        assert_eq!(payload_a, payload_b);
        assert!(hex::decode(&payload_a).is_ok());
    }
}
