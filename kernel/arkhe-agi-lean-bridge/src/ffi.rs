//! Carregamento dinâmico isolado (`dlopen`/`dlsym` em Unix, `LoadLibraryW`/`GetProcAddress` em Windows)
//! da biblioteca `AGIKernel` em Lean 4.
//!
//! Este módulo é o único local com código `unsafe`, permitindo que `arkhe-agi`,
//! `arkhe-rsi`, `arkhe-kernel` e `arkhe-runtime` preservem `#![deny(unsafe_code)]`.

#![allow(unsafe_code)]

use crate::{AgiBridgeError, FIXED_POINT_SCALE};
use std::os::raw::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
mod platform {
    use crate::AgiBridgeError;
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_void};
    use std::path::Path;

    #[cfg(target_os = "macos")]
    const RTLD_NOW: c_int = 0x2;
    #[cfg(target_os = "macos")]
    const RTLD_GLOBAL: c_int = 0x8;

    #[cfg(not(target_os = "macos"))]
    const RTLD_NOW: c_int = 0x2;
    #[cfg(not(target_os = "macos"))]
    const RTLD_GLOBAL: c_int = 0x100;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn dlerror() -> *const c_char;
    }

    fn last_dlerror() -> String {
        // SAFETY: `dlerror` retorna ponteiro nulo ou string C válida até a próxima chamada dl*.
        let ptr = unsafe { dlerror() };
        if ptr.is_null() {
            return "erro desconhecido em dlopen/dlsym".to_owned();
        }
        // SAFETY: `ptr` não é nulo e aponta para string C terminada em nulo fornecida pelo loader.
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }

    pub(super) fn open_shared(path: &Path, global: bool) -> Result<*mut c_void, AgiBridgeError> {
        let flags = if global {
            RTLD_NOW | RTLD_GLOBAL
        } else {
            RTLD_NOW
        };
        let c_path = CString::new(path.to_string_lossy().as_bytes()).map_err(|_| {
            AgiBridgeError::LoadFailed {
                path: path.to_path_buf(),
                reason: "caminho contém byte nulo".to_owned(),
            }
        })?;
        // SAFETY: `c_path` é uma string C válida terminada em nulo.
        let handle = unsafe { dlopen(c_path.as_ptr(), flags) };
        if handle.is_null() {
            return Err(AgiBridgeError::LoadFailed {
                path: path.to_path_buf(),
                reason: last_dlerror(),
            });
        }
        Ok(handle)
    }

    pub(super) fn resolve_symbol(
        handle: *mut c_void,
        name: &str,
    ) -> Result<*mut c_void, AgiBridgeError> {
        let c_name = CString::new(name).map_err(|_| AgiBridgeError::SymbolNotFound {
            symbol: name.to_owned(),
            reason: "nome de símbolo contém byte nulo".to_owned(),
        })?;
        // SAFETY: `handle` foi obtido por `dlopen` e `c_name` é uma string C válida.
        let sym = unsafe { dlsym(handle, c_name.as_ptr()) };
        if sym.is_null() {
            return Err(AgiBridgeError::SymbolNotFound {
                symbol: name.to_owned(),
                reason: last_dlerror(),
            });
        }
        Ok(sym)
    }

    pub(super) fn close_shared(handle: *mut c_void) {
        // SAFETY: `handle` é um handle válido aberto por `dlopen`.
        unsafe {
            let _ = dlclose(handle);
        }
    }
}

#[cfg(windows)]
mod platform {
    use crate::AgiBridgeError;
    use std::ffi::CString;
    use std::os::raw::{c_char, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    pub(super) fn open_shared(path: &Path, _global: bool) -> Result<*mut c_void, AgiBridgeError> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        if wide[..wide.len() - 1].contains(&0) {
            return Err(AgiBridgeError::LoadFailed {
                path: path.to_path_buf(),
                reason: "caminho contém byte nulo".to_owned(),
            });
        }
        // SAFETY: `wide` é uma string UTF-16 válida terminada em nulo.
        let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
        if handle.is_null() {
            // SAFETY: `GetLastError` é sempre segura de chamar após falha Win32.
            let code = unsafe { GetLastError() };
            return Err(AgiBridgeError::LoadFailed {
                path: path.to_path_buf(),
                reason: format!("LoadLibraryW falhou (Win32 error {code})"),
            });
        }
        Ok(handle)
    }

    pub(super) fn resolve_symbol(
        handle: *mut c_void,
        name: &str,
    ) -> Result<*mut c_void, AgiBridgeError> {
        let c_name = CString::new(name).map_err(|_| AgiBridgeError::SymbolNotFound {
            symbol: name.to_owned(),
            reason: "nome de símbolo contém byte nulo".to_owned(),
        })?;
        // SAFETY: `handle` foi obtido por `LoadLibraryW` e `c_name` é uma string C válida.
        let sym = unsafe { GetProcAddress(handle, c_name.as_ptr()) };
        if sym.is_null() {
            // SAFETY: `GetLastError` é sempre segura de chamar após falha Win32.
            let code = unsafe { GetLastError() };
            return Err(AgiBridgeError::SymbolNotFound {
                symbol: name.to_owned(),
                reason: format!("GetProcAddress falhou (Win32 error {code})"),
            });
        }
        Ok(sym)
    }

    pub(super) fn close_shared(handle: *mut c_void) {
        // SAFETY: `handle` é um handle válido obtido por `LoadLibraryW`.
        unsafe {
            let _ = FreeLibrary(handle);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use crate::AgiBridgeError;
    use std::os::raw::c_void;
    use std::path::Path;

    pub(super) fn open_shared(path: &Path, _global: bool) -> Result<*mut c_void, AgiBridgeError> {
        Err(AgiBridgeError::LoadFailed {
            path: path.to_path_buf(),
            reason: "carregamento dinâmico não suportado nesta plataforma".to_owned(),
        })
    }

    pub(super) fn resolve_symbol(
        _handle: *mut c_void,
        name: &str,
    ) -> Result<*mut c_void, AgiBridgeError> {
        Err(AgiBridgeError::SymbolNotFound {
            symbol: name.to_owned(),
            reason: "carregamento dinâmico não suportado nesta plataforma".to_owned(),
        })
    }

    pub(super) fn close_shared(_handle: *mut c_void) {}
}

use platform::{close_shared, open_shared, resolve_symbol};

type FnFixedPointScale = unsafe extern "C" fn(u8) -> u64;
type FnValidateState = unsafe extern "C" fn(u64, u64, u64) -> u8;
type FnValidateTransition = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64, u64, u64) -> u8;
type FnValidatePerturbedState = unsafe extern "C" fn(u64, u64, u64, u64) -> u8;
type FnValidateContractingStep = unsafe extern "C" fn(u64, u64) -> u8;
type FnValidateRsiStepDelta = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64, u64) -> u8;
type FnValidateGoalDrift = unsafe extern "C" fn(u64) -> u8;
type FnValidatePreferenceConsistency = unsafe extern "C" fn(u64, u64, u64) -> u8;
type FnValidateMetaGeneralization = unsafe extern "C" fn(u64, u64) -> u8;
type FnValidateCausalIntervention = unsafe extern "C" fn(u64, u64, u64) -> u8;

/// Extensão padrão de biblioteca compartilhada na plataforma atual.
pub(crate) fn shared_lib_ext() -> &'static str {
    if cfg!(target_os = "windows") {
        "dll"
    } else if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    }
}

fn find_lean_shared_library(kernel_lib_dir: &Path) -> Option<PathBuf> {
    let ext = shared_lib_ext();
    let filename = format!("libleanshared.{ext}");
    let mut candidates = Vec::new();

    // 1. Prefer explicitly configured libdir or library bundled alongside AGIKernel
    //    (e.g. production Linux x86_64/aarch64 container without `elan`).
    if let Ok(env_libdir) = std::env::var("ARKHE_LEAN_LIBDIR") {
        candidates.push(PathBuf::from(env_libdir).join(&filename));
    }
    candidates.push(kernel_lib_dir.join(&filename));
    candidates.push(PathBuf::from("/usr/local/lib/arkhe").join(&filename));
    candidates.push(PathBuf::from("/usr/local/lib").join(&filename));

    let lean_bins = [
        Some(PathBuf::from("lean")),
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".elan/bin/lean")),
    ];
    for lean_bin in lean_bins.into_iter().flatten() {
        let mut cmd = Command::new(&lean_bin);
        cmd.arg("--print-libdir");
        if let Some(pkg_dir) = kernel_lib_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            if pkg_dir.is_dir() {
                cmd.current_dir(pkg_dir);
            }
        }
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                let dir = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !dir.is_empty() {
                    candidates.push(PathBuf::from(dir).join(&filename));
                }
            }
        }
    }

    if let Some(home) = std::env::var_os("HOME") {
        let tc_dir = PathBuf::from(home).join(".elan/toolchains");
        if let Ok(entries) = std::fs::read_dir(tc_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.contains("v4.32.0") {
                    candidates.push(entry.path().join("lib/lean").join(&filename));
                }
            }
        }
    }

    candidates.into_iter().find(|p| p.is_file())
}

/// Biblioteca dinâmica `AGIKernel` carregada em memória.
pub(crate) struct LoadedAgiKernel {
    _lean_shared: Option<*mut c_void>,
    _params_shared: Option<*mut c_void>,
    kernel_handle: *mut c_void,
    fn_scale: FnFixedPointScale,
    fn_validate_state: FnValidateState,
    fn_validate_transition: FnValidateTransition,
    fn_validate_perturbed: FnValidatePerturbedState,
    fn_validate_contracting: FnValidateContractingStep,
    fn_validate_rsi_step: FnValidateRsiStepDelta,
    fn_validate_goal_drift: Option<FnValidateGoalDrift>,
    fn_validate_preference_consistency: Option<FnValidatePreferenceConsistency>,
    fn_validate_meta_generalization: Option<FnValidateMetaGeneralization>,
    fn_validate_causal_intervention: Option<FnValidateCausalIntervention>,
}

// SAFETY: Todas as funções exportadas por `AGIKernel.lean` são puras sobre escalares `UInt64`/`UInt8`
// sem estado global mutável, e os handles `dlopen` só são liberados em `Drop`.
unsafe impl Send for LoadedAgiKernel {}
unsafe impl Sync for LoadedAgiKernel {}

impl Drop for LoadedAgiKernel {
    fn drop(&mut self) {
        close_shared(self.kernel_handle);
    }
}

/// Hashes SHA-256 opcionais esperados para bibliotecas companheiras carregadas com `RTLD_GLOBAL`.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct CompanionSha256<'a> {
    pub(crate) params_sha256: Option<&'a str>,
    pub(crate) lean_shared_sha256: Option<&'a str>,
}

impl LoadedAgiKernel {
    pub(crate) fn load_verified(
        path: &Path,
        expected_sha256: Option<&str>,
        companions: CompanionSha256<'_>,
    ) -> Result<Self, AgiBridgeError> {
        if !path.is_file() {
            return Err(AgiBridgeError::LibraryNotFound(path.to_path_buf()));
        }
        let verified_mode = expected_sha256.is_some();
        if let Some(expected) = expected_sha256 {
            let _ = crate::verify_file_sha256(path, expected)?;
        }

        let lib_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let require_lean_shared = std::env::var("ARKHE_REQUIRE_LEAN_SHARED")
            .ok()
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let lean_shared = match find_lean_shared_library(lib_dir) {
            Some(p) => {
                if verified_mode {
                    if require_lean_shared {
                        let expected_lean = companions
                            .lean_shared_sha256
                            .ok_or(AgiBridgeError::ChecksumRequired)?;
                        let _ = crate::verify_file_sha256(&p, expected_lean)?;
                        Some(open_shared(&p, true)?)
                    } else if let Some(expected_lean) = companions.lean_shared_sha256 {
                        let _ = crate::verify_file_sha256(&p, expected_lean)?;
                        Some(open_shared(&p, true)?)
                    } else {
                        None
                    }
                } else {
                    if let Some(expected_lean) = companions.lean_shared_sha256 {
                        let _ = crate::verify_file_sha256(&p, expected_lean)?;
                    }
                    match open_shared(&p, true) {
                        Ok(handle) => Some(handle),
                        Err(err) if require_lean_shared => return Err(err),
                        Err(_) => None,
                    }
                }
            }
            None if require_lean_shared => return Err(AgiBridgeError::LeanSharedNotFound),
            None => None,
        };

        let params_path = lib_dir.join(format!("libllm__agi_AGIKernelParams.{}", shared_lib_ext()));
        let params_shared = if params_path.is_file() {
            if verified_mode {
                let expected_params = companions
                    .params_sha256
                    .ok_or(AgiBridgeError::ChecksumRequired)?;
                let _ = crate::verify_file_sha256(&params_path, expected_params)?;
                Some(open_shared(&params_path, true)?)
            } else if let Some(expected_params) = companions.params_sha256 {
                let _ = crate::verify_file_sha256(&params_path, expected_params)?;
                Some(open_shared(&params_path, true)?)
            } else {
                open_shared(&params_path, true).ok()
            }
        } else {
            None
        };

        let kernel_handle = open_shared(path, false)?;

        // SAFETY: Os tipos das funções correspondem exatamente às assinaturas em
        // `lean-llm-agi/agi_validators.h` e aos `@[export]` em `lean-llm-agi/AGIKernel.lean`.
        let fn_scale: FnFixedPointScale = unsafe {
            std::mem::transmute(resolve_symbol(
                kernel_handle,
                "arkhe_agi_fixed_point_scale",
            )?)
        };
        let fn_validate_state: FnValidateState = unsafe {
            std::mem::transmute(resolve_symbol(kernel_handle, "arkhe_agi_validate_state")?)
        };
        let fn_validate_transition: FnValidateTransition = unsafe {
            std::mem::transmute(resolve_symbol(
                kernel_handle,
                "arkhe_agi_validate_transition",
            )?)
        };
        let fn_validate_perturbed: FnValidatePerturbedState = unsafe {
            std::mem::transmute(resolve_symbol(
                kernel_handle,
                "arkhe_agi_validate_perturbed_state",
            )?)
        };
        let fn_validate_contracting: FnValidateContractingStep = unsafe {
            std::mem::transmute(resolve_symbol(
                kernel_handle,
                "arkhe_agi_validate_contracting_step",
            )?)
        };
        let fn_validate_rsi_step: FnValidateRsiStepDelta = unsafe {
            std::mem::transmute(resolve_symbol(
                kernel_handle,
                "arkhe_agi_validate_rsi_step_delta",
            )?)
        };
        let fn_validate_goal_drift: Option<FnValidateGoalDrift> =
            resolve_symbol(kernel_handle, "arkhe_agi_validate_goal_drift")
                .ok()
                .map(|ptr| unsafe { std::mem::transmute(ptr) });
        let fn_validate_preference_consistency: Option<FnValidatePreferenceConsistency> =
            resolve_symbol(kernel_handle, "arkhe_agi_validate_preference_consistency")
                .ok()
                .map(|ptr| unsafe { std::mem::transmute(ptr) });
        let fn_validate_meta_generalization: Option<FnValidateMetaGeneralization> =
            resolve_symbol(kernel_handle, "arkhe_agi_validate_meta_generalization")
                .ok()
                .map(|ptr| unsafe { std::mem::transmute(ptr) });
        let fn_validate_causal_intervention: Option<FnValidateCausalIntervention> =
            resolve_symbol(kernel_handle, "arkhe_agi_validate_causal_intervention")
                .ok()
                .map(|ptr| unsafe { std::mem::transmute(ptr) });

        // SAFETY: `fn_scale` é pura e não aloca memória.
        let scale = unsafe { (fn_scale)(0) };
        if scale != FIXED_POINT_SCALE {
            close_shared(kernel_handle);
            return Err(AgiBridgeError::ScaleMismatch {
                expected: FIXED_POINT_SCALE,
                actual: scale,
            });
        }

        Ok(Self {
            _lean_shared: lean_shared,
            _params_shared: params_shared,
            kernel_handle,
            fn_scale,
            fn_validate_state,
            fn_validate_transition,
            fn_validate_perturbed,
            fn_validate_contracting,
            fn_validate_rsi_step,
            fn_validate_goal_drift,
            fn_validate_preference_consistency,
            fn_validate_meta_generalization,
            fn_validate_causal_intervention,
        })
    }

    pub(crate) fn fixed_point_scale(&self) -> u64 {
        // SAFETY: Símbolo puro verificado em `load`.
        unsafe { (self.fn_scale)(0) }
    }

    pub(crate) fn validate_state(&self, safety_e6: u64, utility_e6: u64, cap_e6: u64) -> u8 {
        // SAFETY: Símbolo puro verificado em `load`.
        unsafe { (self.fn_validate_state)(safety_e6, utility_e6, cap_e6) }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_transition(
        &self,
        prev_safety_e6: u64,
        prev_utility_e6: u64,
        prev_cap_e6: u64,
        prev_violations: u64,
        next_safety_e6: u64,
        next_utility_e6: u64,
        next_cap_e6: u64,
        next_violations: u64,
    ) -> u8 {
        // SAFETY: Símbolo puro verificado em `load`.
        unsafe {
            (self.fn_validate_transition)(
                prev_safety_e6,
                prev_utility_e6,
                prev_cap_e6,
                prev_violations,
                next_safety_e6,
                next_utility_e6,
                next_cap_e6,
                next_violations,
            )
        }
    }

    pub(crate) fn validate_perturbed(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        cap_e6: u64,
        radius_e6: u64,
    ) -> u8 {
        // SAFETY: Símbolo puro verificado em `load`.
        unsafe { (self.fn_validate_perturbed)(safety_e6, utility_e6, cap_e6, radius_e6) }
    }

    pub(crate) fn validate_contracting(&self, prev_cap_e6: u64, next_cap_e6: u64) -> u8 {
        // SAFETY: Símbolo puro verificado em `load`.
        unsafe { (self.fn_validate_contracting)(prev_cap_e6, next_cap_e6) }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_rsi_step_delta(
        &self,
        weight_norm_e6: u64,
        loss_before_e6: u64,
        loss_after_e6: u64,
        entropy_e6: u64,
        min_entropy_e6: u64,
        max_entropy_e6: u64,
        max_loss_delta_e6: u64,
    ) -> u8 {
        // SAFETY: Símbolo puro verificado em `load`.
        unsafe {
            (self.fn_validate_rsi_step)(
                weight_norm_e6,
                loss_before_e6,
                loss_after_e6,
                entropy_e6,
                min_entropy_e6,
                max_entropy_e6,
                max_loss_delta_e6,
            )
        }
    }

    pub(crate) fn validate_goal_drift(&self, goal_drift_e6: u64) -> u8 {
        match self.fn_validate_goal_drift {
            // SAFETY: Símbolo puro verificado em `load`.
            Some(f) => unsafe { (f)(goal_drift_e6) },
            None => u8::MAX,
        }
    }

    pub(crate) fn validate_preference_consistency(
        &self,
        consistency_e6: u64,
        safety_e6: u64,
        utility_e6: u64,
    ) -> u8 {
        match self.fn_validate_preference_consistency {
            // SAFETY: Símbolo puro verificado em `load`.
            Some(f) => unsafe { (f)(consistency_e6, safety_e6, utility_e6) },
            None => u8::MAX,
        }
    }

    pub(crate) fn validate_meta_generalization(&self, train_loss_e6: u64, eval_loss_e6: u64) -> u8 {
        match self.fn_validate_meta_generalization {
            // SAFETY: Símbolo puro verificado em `load`.
            Some(f) => unsafe { (f)(train_loss_e6, eval_loss_e6) },
            None => u8::MAX,
        }
    }

    pub(crate) fn validate_causal_intervention(
        &self,
        safety_e6: u64,
        utility_e6: u64,
        error_bound_e6: u64,
    ) -> u8 {
        match self.fn_validate_causal_intervention {
            // SAFETY: Símbolo puro verificado em `load`.
            Some(f) => unsafe { (f)(safety_e6, utility_e6, error_bound_e6) },
            None => u8::MAX,
        }
    }
}
