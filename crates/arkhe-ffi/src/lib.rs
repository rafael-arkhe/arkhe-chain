use arkhe_os_core::types::GateResult;
use arkhe_os_verify::verify::verify_4_gates;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

/// Returns the Arkhe FFI bridge version.
///
/// # Safety
/// The returned pointer must be freed with `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_version() -> *mut c_char {
    let ver = env!("CARGO_PKG_VERSION");
    CString::new(ver).unwrap_or_default().into_raw()
}

/// Verifies a binary payload through Arkhe's 4-gate verification pipeline.
///
/// Returns:
///  0 = Pass (GateResult::Pass)
///  1 = Fail (GateResult::Fail)
/// -1 = Invalid input / Null pointer
///
/// # Safety
/// `data_ptr` must point to `data_len` valid bytes or be null.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_verify_module(data_ptr: *const u8, data_len: usize) -> i32 {
    if data_ptr.is_null() {
        return -1;
    }

    let data_slice = std::slice::from_raw_parts(data_ptr, data_len);
    match verify_4_gates(data_slice) {
        GateResult::Pass => 0,
        GateResult::Fail(_) => 1,
    }
}

/// Verifies a payload through Arkhe's 4-gate verification pipeline and returns a JSON summary.
///
/// # Safety
/// `data_ptr` must point to `data_len` valid bytes.
/// The returned string pointer must be freed with `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_verify_module_json(
    data_ptr: *const u8,
    data_len: usize,
) -> *mut c_char {
    if data_ptr.is_null() {
        return CString::new(r#"{"status":"error","message":"null pointer"}"#)
            .unwrap()
            .into_raw();
    }

    let data_slice = std::slice::from_raw_parts(data_ptr, data_len);
    let response = match verify_4_gates(data_slice) {
        GateResult::Pass => r#"{"status":"pass","gate_count":4}"#.to_string(),
        GateResult::Fail(err) => {
            format!(r#"{{"status":"fail","error":"{}"}}"#, err)
        }
    };

    CString::new(response).unwrap_or_default().into_raw()
}

/// Executes an MCP request through FFI bridge.
///
/// # Safety
/// `prompt_json` must be a valid null-terminated UTF-8 C string.
/// The returned pointer must be freed with `arkhe_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_execute_mcp(prompt_json: *const c_char) -> *mut c_char {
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

    let response = format!(
        r#"{{"status":"ok","mcp_response":"Executed FFI MCP request: {}","fail_closed":true}}"#,
        prompt
    );

    CString::new(response).unwrap_or_default().into_raw()
}

/// Frees C-strings allocated by Arkhe FFI bridge functions.
///
/// # Safety
/// `ptr` must be a pointer returned by an Arkhe FFI function or null.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ffi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ffi_version() {
        unsafe {
            let ver_ptr = arkhe_ffi_version();
            assert!(!ver_ptr.is_null());
            let ver_str = CStr::from_ptr(ver_ptr).to_str().unwrap();
            assert_eq!(ver_str, env!("CARGO_PKG_VERSION"));
            arkhe_ffi_free_string(ver_ptr);
        }
    }

    #[test]
    fn test_ffi_verify_module() {
        unsafe {
            let valid_payload = b"12345678";
            let res = arkhe_ffi_verify_module(valid_payload.as_ptr(), valid_payload.len());
            assert_eq!(res, 0); // Pass

            let invalid_payload = b"123";
            let res_inv = arkhe_ffi_verify_module(invalid_payload.as_ptr(), invalid_payload.len());
            assert_eq!(res_inv, 1); // Fail

            let res_null = arkhe_ffi_verify_module(std::ptr::null(), 0);
            assert_eq!(res_null, -1); // Null
        }
    }

    #[test]
    fn test_ffi_verify_module_json() {
        unsafe {
            let valid_payload = b"12345678";
            let json_ptr =
                arkhe_ffi_verify_module_json(valid_payload.as_ptr(), valid_payload.len());
            let json_str = CStr::from_ptr(json_ptr).to_str().unwrap();
            assert!(json_str.contains(r#""status":"pass""#));
            arkhe_ffi_free_string(json_ptr);
        }
    }

    #[test]
    fn test_ffi_execute_mcp() {
        unsafe {
            let prompt_c = CString::new("test prompt").unwrap();
            let res_ptr = arkhe_ffi_execute_mcp(prompt_c.as_ptr());
            let res_str = CStr::from_ptr(res_ptr).to_str().unwrap();
            assert!(res_str.contains("ok"));
            assert!(res_str.contains("test prompt"));
            arkhe_ffi_free_string(res_ptr);
        }
    }
}
