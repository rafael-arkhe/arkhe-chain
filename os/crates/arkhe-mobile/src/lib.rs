use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileInitConfig {
    pub trust_anchor: String,
    pub max_memory_mb: u32,
    pub enable_pqc: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileStatus {
    pub initialized: bool,
    pub layer: u8,
    pub version: String,
    pub trust_anchor: String,
}

static INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Initializes the Arkhe OS kernel context for mobile execution.
///
/// # Safety
/// `config_json` must be a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_init(config_json: *const c_char) -> *mut c_char {
    if config_json.is_null() {
        return CString::new(r#"{"status":"error","message":"null pointer"}"#)
            .unwrap()
            .into_raw();
    }

    let c_str = match CStr::from_ptr(config_json).to_str() {
        Ok(s) => s,
        Err(_) => {
            return CString::new(r#"{"status":"error","message":"invalid utf-8"}"#)
                .unwrap()
                .into_raw();
        }
    };

    let config: MobileInitConfig = match serde_json::from_str(c_str) {
        Ok(cfg) => cfg,
        Err(e) => {
            let err_msg = format!(r#"{{"status":"error","message":"{}"}}"#, e);
            return CString::new(err_msg).unwrap().into_raw();
        }
    };

    INITIALIZED.store(true, std::sync::atomic::Ordering::SeqCst);

    let response = format!(
        r#"{{"status":"ok","trust_anchor":"{}","pqc_requested":{},"pqc_active":false}}"#,
        config.trust_anchor, config.enable_pqc
    );

    CString::new(response).unwrap().into_raw()
}

/// Verifies a cryptographic payload hash against Arkhe zero-trust invariants on mobile.
///
/// # Safety
/// `hash_ptr` must be a valid null-terminated C string.
/// Returns 1 on success, 0 on verification failure, -1 on invalid input.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_verify(hash_ptr: *const c_char) -> i32 {
    if hash_ptr.is_null() {
        return -1;
    }

    let hash_str = match CStr::from_ptr(hash_ptr).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };

    match arkhe_os_verify::verify::verify_4_gates(hash_str.as_bytes()) {
        arkhe_os_core::types::GateResult::Pass => 1,
        arkhe_os_core::types::GateResult::Fail(_) => 0,
    }
}

/// Executes an MCP AI context route directly on mobile device.
///
/// # Safety
/// `prompt_json` must be a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_execute_mcp(prompt_json: *const c_char) -> *mut c_char {
    if prompt_json.is_null() {
        return CString::new(r#"{"status":"error","message":"null prompt"}"#)
            .unwrap()
            .into_raw();
    }

    let prompt = match CStr::from_ptr(prompt_json).to_str() {
        Ok(s) => s,
        Err(_) => {
            return CString::new(r#"{"status":"error","message":"invalid utf-8"}"#)
                .unwrap()
                .into_raw();
        }
    };

    let _ = prompt;
    let response = r#"{"status":"unavailable","fail_closed":true,"detail":"MCP execution is not bound to a verified model"}"#;

    CString::new(response).unwrap().into_raw()
}

/// Returns the current state status of Arkhe mobile runtime.
#[no_mangle]
pub extern "C" fn arkhe_mobile_status() -> *mut c_char {
    let status = MobileStatus {
        initialized: INITIALIZED.load(std::sync::atomic::Ordering::SeqCst),
        layer: 3,
        version: env!("CARGO_PKG_VERSION").to_string(),
        trust_anchor: "arkhe:mobile-node-2026".to_string(),
    };

    let json = serde_json::to_string(&status).unwrap_or_default();
    CString::new(json).unwrap().into_raw()
}

/// Frees C-strings allocated by Arkhe FFI functions.
///
/// # Safety
/// `ptr` must be a pointer returned by an Arkhe FFI function or null.
#[no_mangle]
pub unsafe extern "C" fn arkhe_mobile_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mobile_init_and_status() {
        unsafe {
            let config =
                r#"{"trust_anchor":"arkhe:test-anchor","max_memory_mb":16,"enable_pqc":true}"#;
            let config_c = CString::new(config).unwrap();
            let init_res_ptr = arkhe_mobile_init(config_c.as_ptr());
            let init_res = CStr::from_ptr(init_res_ptr).to_str().unwrap();
            assert!(init_res.contains("ok"));
            arkhe_mobile_free_string(init_res_ptr);

            let status_ptr = arkhe_mobile_status();
            let status = CStr::from_ptr(status_ptr).to_str().unwrap();
            assert!(status.contains("initialized\":true"));
            arkhe_mobile_free_string(status_ptr);

            let hash_c = CString::new("blake3_hash_1234567890").unwrap();
            let verify_res = arkhe_mobile_verify(hash_c.as_ptr());
            assert_eq!(verify_res, 0);
        }
    }
}
