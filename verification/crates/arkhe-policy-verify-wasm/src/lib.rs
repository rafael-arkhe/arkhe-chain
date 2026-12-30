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
    arkhe_verify_core::policy::evaluate_json_bytes(request, context)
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

#[cfg(all(test, feature = "js-bindings"))]
mod tests {
    use super::policy_check_bytes;

    fn sample_policy_request_json() -> String {
        let zero32 = vec![0u8; 32];
        let zero64 = vec![0u8; 64];
        let action = serde_json::json!({
            "operation_id": "op-1",
            "amount_cents": 100,
            "module_id": "mod.a",
            "module_version": "1.0.0",
            "payload": []
        });
        serde_json::json!({
            "action": action,
            "parameters_digest": zero32,
            "record_hash": zero32,
            "worker_record": {
                "worker_id": "worker-1",
                "action": action,
                "intent_digest": zero32,
                "signature": zero64
            },
            "signed_intent": {
                "intent": {
                    "principal_id": "alice",
                    "audience": "arkhe-test",
                    "policy_digest": zero32,
                    "not_before": 100,
                    "expires_at": 200,
                    "action": action
                },
                "signature": zero64
            }
        })
        .to_string()
    }

    fn sample_policy_context_json(extra_principal_entry: bool) -> String {
        let zero32 = serde_json::to_string(&vec![0u8; 32]).expect("serialize zero32");
        let one32 = serde_json::to_string(&vec![1u8; 32]).expect("serialize one32");
        let principal_keys = if extra_principal_entry {
            format!(r#"{{"alice":{zero32},"alice":{one32}}}"#)
        } else {
            format!(r#"{{"alice":{zero32}}}"#)
        };
        format!(
            r#"{{"policy":{{"policy_id":"p1","max_amount_cents":1000,"allowed":[["mod.a","1.0.0"]]}},"principal_keys":{principal_keys},"worker_keys":{{"worker-1":{zero32}}},"audience":"arkhe-test","now":150}}"#
        )
    }

    #[test]
    fn policy_check_bytes_rejects_duplicate_json_keys_fail_closed() {
        let req = sample_policy_request_json();
        let valid_ctx = sample_policy_context_json(false);
        // Valid JSON parses and reaches policy::evaluate (returns 0 for dummy signature, not -1).
        assert_eq!(
            policy_check_bytes(req.as_bytes(), valid_ctx.as_bytes()),
            0,
            "valid JSON must reach policy evaluation instead of failing parse"
        );

        // Duplicate key inside BTreeMap `principal_keys` must be rejected fail-closed (-1).
        let dup_ctx = sample_policy_context_json(true);
        assert_eq!(
            policy_check_bytes(req.as_bytes(), dup_ctx.as_bytes()),
            -1,
            "duplicate JSON key in context.principal_keys must fail closed with -1"
        );

        // Duplicate top-level key in request must also fail closed (-1).
        let dup_req = format!(
            r#"{{"record_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],{}"#,
            req.strip_prefix('{').expect("json object")
        );
        assert_eq!(
            policy_check_bytes(dup_req.as_bytes(), valid_ctx.as_bytes()),
            -1,
            "duplicate JSON key in request must fail closed with -1"
        );
    }
}
