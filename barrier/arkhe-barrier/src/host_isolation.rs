//! Host-level kernel isolation (Linux Landlock LSM or Firecracker microVM) and
//! sealed [`BarrierQualification`] digest verification.
//!
//! Security contract:
//! - Before effect execution is enabled, the host execution layer must verify
//!   that the active [`BarrierQualification`] matches an operator-pinned sealed
//!   digest (`verify_sealed_qualification_digest`).
//! - The host execution layer must enforce either Linux Landlock LSM filesystem
//!   / network confinement or a verified Firecracker microVM jailer boundary.
//! - Any missing digest, digest mismatch, or unavailable required isolation
//!   backend fails closed.

use crate::{image_is_sha256_digest, BarrierQualification, HoldReason};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Minimum Linux Landlock ABI version required when Landlock LSM is selected.
pub const MIN_LANDLOCK_ABI_VERSION: u32 = 1;

/// Minimum Linux Landlock ABI version required when `restrict_network` TCP confinement is enabled
/// (`LANDLOCK_ACCESS_NET_BIND_TCP` / `LANDLOCK_ACCESS_NET_CONNECT_TCP`).
pub const MIN_LANDLOCK_NET_ABI_VERSION: u32 = 4;

/// Cgroup v2 `cpu.max` limit matching `config/runtime-unified-contract.json` (`cpu_quota: 0.5`).
pub const FIRECRACKER_CGROUP_CPU_MAX: &str = "50000 100000";

/// Cgroup v2 `pids.max` limit matching `config/runtime-unified-contract.json`.
pub const FIRECRACKER_CGROUP_PIDS_MAX: u32 = 16;

/// Cgroup v2 `memory.swap.max` limit matching `config/runtime-unified-contract.json`.
pub const FIRECRACKER_CGROUP_SWAP_MAX: u64 = 0;

/// Landlock ABI v4 TCP bind access right (`LANDLOCK_ACCESS_NET_BIND_TCP`).
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;

/// Landlock ABI v4 TCP connect access right (`LANDLOCK_ACCESS_NET_CONNECT_TCP`).
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// Combined Landlock ABI v4 TCP access rights (bind + connect).
pub const LANDLOCK_ACCESS_NET_TCP_ALL: u64 =
    LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;

/// Default KVM character device path on Linux hosts.
pub const DEFAULT_KVM_DEVICE_PATH: &str = "/dev/kvm";

/// Environment variables that attempt to enable permissive/unconfined sandbox fallbacks.
/// Strictly forbidden in [`SandboxRuntimeMode::Production`].
pub const FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS: &[&str] = &[
    "ARKHE_SANDBOX_PERMISSIVE_FALLBACK",
    "ARKHE_ALLOW_PERMISSIVE_SANDBOX",
    "ARKHE_SANDBOX_FALLBACK",
    "ARKHE_ALLOW_UNCONFINED",
    "ARKHE_DISABLE_SANDBOX",
];

/// Operational mode governing host sandbox enforcement (defaults fail-closed to `Production`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxRuntimeMode {
    /// Production posture: strictly fail-closed. Requires active Landlock LSM (ABI >= 4
    /// with `restrict_network = true`) or verified Firecracker microVM jailer.
    /// Any missing policy, permissive fallback flag, or backend failure aborts with error.
    Production,
    /// Non-production development/test posture (still requires an explicit policy; never unconfined).
    Development,
}

impl SandboxRuntimeMode {
    /// Resolve runtime mode from `ARKHE_ENV`, defaulting fail-closed to [`Self::Production`].
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var("ARKHE_ENV").ok().as_deref())
    }

    /// Parse an optional `ARKHE_ENV` value; empty or unknown values default fail-closed to [`Self::Production`].
    #[must_use]
    pub fn from_env_value(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("development" | "dev" | "local" | "test") => Self::Development,
            _ => Self::Production,
        }
    }
}

/// Reject any permissive sandbox fallback environment variable when running in production.
pub fn reject_permissive_fallback_env_with<F>(
    mode: SandboxRuntimeMode,
    get_env: F,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<String>,
{
    if mode != SandboxRuntimeMode::Production {
        return Ok(());
    }
    for var in FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS {
        if let Some(raw) = get_env(var) {
            let normalized = raw.trim().to_ascii_lowercase();
            if !matches!(
                normalized.as_str(),
                "" | "0" | "false" | "none" | "disabled" | "fail_closed"
            ) {
                return Err(format!(
                    "FAIL_CLOSED: permissive sandbox fallback env '{var}={raw}' is forbidden in production"
                ));
            }
        }
    }
    Ok(())
}

/// Check process environment variables against [`FORBIDDEN_PRODUCTION_SANDBOX_FALLBACK_ENVS`].
pub fn reject_permissive_fallback_env(mode: SandboxRuntimeMode) -> Result<(), String> {
    reject_permissive_fallback_env_with(mode, |name| std::env::var(name).ok())
}

/// Validate a host isolation policy under the given [`SandboxRuntimeMode`] (fail-closed).
///
/// In [`SandboxRuntimeMode::Production`]:
/// - `None` (missing sandbox policy / unconfined fallback) is rejected.
/// - `LandlockLsm` requires `restrict_network == true` and `min_abi_version >= 4`
///   (forbidding silent degradation to filesystem-only or ABI < 4).
/// - `FirecrackerMicroVm` requires all structural invariants (`seccomp_strict == true`,
///   non-root UID/GID, pinned SHA-256 kernel/rootfs digests).
pub fn validate_host_isolation_for_mode(
    policy: Option<&HostIsolationPolicy>,
    mode: SandboxRuntimeMode,
) -> Result<(), String> {
    let policy = policy.ok_or_else(|| {
        "FAIL_CLOSED: host_isolation (landlock_lsm or firecracker_micro_vm) is required; permissive unconfined fallback is forbidden"
            .to_owned()
    })?;
    policy.validate()?;

    if mode == SandboxRuntimeMode::Production {
        if let HostIsolationPolicy::LandlockLsm(ll) = policy {
            if !ll.restrict_network {
                return Err(
                    "FAIL_CLOSED: production Landlock policy requires restrict_network=true (ABI >= 4); permissive filesystem-only fallback is forbidden"
                        .into(),
                );
            }
            if ll.min_abi_version < MIN_LANDLOCK_NET_ABI_VERSION {
                return Err(format!(
                    "FAIL_CLOSED: production Landlock policy requires min_abi_version >= {MIN_LANDLOCK_NET_ABI_VERSION} (got {}); permissive ABI downgrade is forbidden",
                    ll.min_abi_version
                ));
            }
        }
    }
    Ok(())
}

/// Enforce host isolation under [`SandboxRuntimeMode`] with zero permissive fallback.
pub fn enforce_host_isolation_for_mode(
    policy: Option<&HostIsolationPolicy>,
    mode: SandboxRuntimeMode,
) -> Result<HostIsolationAttestation, String> {
    reject_permissive_fallback_env(mode)?;
    validate_host_isolation_for_mode(policy, mode)?;
    let policy = policy.expect("validated Some(HostIsolationPolicy)");
    let attestation = enforce_host_isolation(policy)?;
    if !attestation.enforced {
        return Err("FAIL_CLOSED: host isolation attestation reported enforced=false".into());
    }
    if mode == SandboxRuntimeMode::Production && !attestation.network_restricted {
        return Err(
            "FAIL_CLOSED: production host isolation requires active network confinement (network_restricted=true)"
                .into(),
        );
    }
    Ok(attestation)
}
/// Configuration for Linux Landlock LSM process confinement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandlockPolicy {
    /// Minimum required Landlock ABI version (1..=6).
    #[serde(default = "default_min_landlock_abi")]
    pub min_abi_version: u32,
    /// Host paths granted read-only access under Landlock.
    #[serde(default)]
    pub allowed_read_paths: Vec<PathBuf>,
    /// Host paths granted read-write access under Landlock (e.g. state WAL / socket dir).
    #[serde(default)]
    pub allowed_rw_paths: Vec<PathBuf>,
    /// Require Landlock TCP network restriction when ABI >= 4.
    #[serde(default = "default_true")]
    pub restrict_network: bool,
}

fn default_min_landlock_abi() -> u32 {
    MIN_LANDLOCK_ABI_VERSION
}

fn default_true() -> bool {
    true
}

/// Configuration for Firecracker microVM jailer isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerPolicy {
    /// Absolute path to the Firecracker `jailer` binary.
    pub jailer_binary: PathBuf,
    /// Absolute path to the Firecracker VMM binary.
    pub firecracker_binary: PathBuf,
    /// Absolute path to the guest kernel image verified before launch.
    pub kernel_image_path: PathBuf,
    /// Immutable SHA-256 digest (`sha256:<64 lowercase hex>`) of the guest kernel image.
    pub kernel_image_sha256: String,
    /// Absolute path to the read-only guest rootfs image verified before launch.
    pub rootfs_path: PathBuf,
    /// Immutable SHA-256 digest (`sha256:<64 lowercase hex>`) of the read-only guest rootfs.
    pub rootfs_sha256: String,
    /// Dedicated non-root UID used by the jailer.
    pub uid: u32,
    /// Dedicated non-root GID used by the jailer.
    pub gid: u32,
    /// Bounded guest vCPU count (1..=8).
    pub vcpu_count: u8,
    /// Bounded guest memory in MiB (64..=4096).
    pub mem_size_mib: u32,
    /// Enforce seccomp level 2 (strict) inside Firecracker.
    #[serde(default = "default_true")]
    pub seccomp_strict: bool,
}

/// Selected host execution isolation backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum HostIsolationPolicy {
    LandlockLsm(LandlockPolicy),
    FirecrackerMicroVm(FirecrackerPolicy),
}

/// Attestation record returned after verifying and enforcing host isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostIsolationAttestation {
    pub backend: String,
    pub enforced: bool,
    pub kernel_lsm_list: Vec<String>,
    pub landlock_abi_version: Option<u32>,
    pub policy_digest: [u8; 32],
    /// Whether TCP network confinement is enforced (Landlock ABI v4 or Firecracker microVM).
    #[serde(default)]
    pub network_restricted: bool,
    /// PID of the spawned Firecracker `jailer` process when Firecracker backend is active.
    #[serde(default)]
    pub jailer_pid: Option<u32>,
    /// Verified `sha256:<hex>` digest of the guest kernel image when Firecracker backend is active.
    #[serde(default)]
    pub verified_kernel_sha256: Option<String>,
    /// Verified `sha256:<hex>` digest of the guest rootfs image when Firecracker backend is active.
    #[serde(default)]
    pub verified_rootfs_sha256: Option<String>,
    /// Whether `/dev/kvm` availability was verified before microVM launch.
    #[serde(default)]
    pub kvm_verified: bool,
}

impl HostIsolationPolicy {
    /// Deterministic BLAKE3 digest over the host isolation policy.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:BARRIER:HOST-ISOLATION:v1\0");
        let bytes = serde_json::to_vec(self).expect("serializable host isolation policy");
        hasher.update(&bytes);
        *hasher.finalize().as_bytes()
    }

    /// Validate structural invariants of the host isolation policy (fail-closed).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::LandlockLsm(policy) => {
                if policy.min_abi_version < MIN_LANDLOCK_ABI_VERSION {
                    return Err(format!(
                        "FAIL_CLOSED: landlock min_abi_version {} < {}",
                        policy.min_abi_version, MIN_LANDLOCK_ABI_VERSION
                    ));
                }
                for p in policy
                    .allowed_read_paths
                    .iter()
                    .chain(policy.allowed_rw_paths.iter())
                {
                    if !p.is_absolute() {
                        return Err(format!(
                            "FAIL_CLOSED: landlock path '{}' must be absolute",
                            p.display()
                        ));
                    }
                }
                Ok(())
            }
            Self::FirecrackerMicroVm(policy) => {
                if !policy.jailer_binary.is_absolute() || !policy.firecracker_binary.is_absolute() {
                    return Err(
                        "FAIL_CLOSED: firecracker jailer_binary and firecracker_binary must be absolute paths"
                            .into(),
                    );
                }
                if !policy.kernel_image_path.is_absolute() || !policy.rootfs_path.is_absolute() {
                    return Err(
                        "FAIL_CLOSED: firecracker kernel_image_path and rootfs_path must be absolute paths"
                            .into(),
                    );
                }
                if !image_is_sha256_digest(&policy.kernel_image_sha256) {
                    return Err(
                        "FAIL_CLOSED: firecracker kernel_image_sha256 must be sha256:<64 lowercase hex>"
                            .into(),
                    );
                }
                if !image_is_sha256_digest(&policy.rootfs_sha256) {
                    return Err(
                        "FAIL_CLOSED: firecracker rootfs_sha256 must be sha256:<64 lowercase hex>"
                            .into(),
                    );
                }
                if policy.uid == 0 || policy.gid == 0 {
                    return Err(
                        "FAIL_CLOSED: firecracker jailer uid and gid must be non-root".into(),
                    );
                }
                if policy.vcpu_count == 0 || policy.vcpu_count > 8 {
                    return Err(
                        "FAIL_CLOSED: firecracker vcpu_count must be between 1 and 8".into(),
                    );
                }
                if policy.mem_size_mib < 64 || policy.mem_size_mib > 4096 {
                    return Err(
                        "FAIL_CLOSED: firecracker mem_size_mib must be between 64 and 4096".into(),
                    );
                }
                if !policy.seccomp_strict {
                    return Err(
                        "FAIL_CLOSED: firecracker seccomp_strict must remain enabled".into(),
                    );
                }
                Ok(())
            }
        }
    }
}

/// Verify that a [`BarrierQualification`] matches an operator-pinned sealed
/// BLAKE3 digest in constant time before enabling effect execution.
pub fn verify_sealed_qualification_digest(
    qualification: Option<&BarrierQualification>,
    expected_digest: &[u8; 32],
) -> Result<[u8; 32], HoldReason> {
    if *expected_digest == [0u8; 32] {
        return Err(HoldReason::QualificationInvalid);
    }
    let Some(qualification) = qualification else {
        return Err(HoldReason::QualificationInvalid);
    };
    let actual = qualification.digest();
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected_digest.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(HoldReason::QualificationInvalid);
    }
    Ok(actual)
}

/// Parse a 64-char hex sealed `BarrierQualification` digest.
pub fn parse_sealed_digest_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| format!("FAIL_CLOSED: invalid sealed qualification digest hex: {e}"))?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| {
        "FAIL_CLOSED: sealed qualification digest must be 32 bytes (64 hex chars)".to_owned()
    })?;
    if arr == [0u8; 32] {
        return Err("FAIL_CLOSED: sealed qualification digest must not be all zeros".into());
    }
    Ok(arr)
}

/// Read active Linux Security Modules from `/sys/kernel/security/lsm`.
pub fn active_linux_lsms() -> Vec<String> {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .ok()
        .map(|raw| {
            raw.trim()
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Probe Linux Landlock ABI version via `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
#[cfg(target_os = "linux")]
pub fn probe_landlock_abi() -> Option<u32> {
    // x86_64: SYS_landlock_create_ruleset = 444; aarch64: 444 as well on Linux >= 5.13.
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    // SAFETY: Calling `landlock_create_ruleset` with NULL attr, size 0, and VERSION flag
    // is a pure read-only kernel ABI query that returns the ABI version >= 1 or -1 on error.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc > 0 {
        u32::try_from(rc).ok()
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub fn probe_landlock_abi() -> Option<u32> {
    None
}

/// Validate that a detected host Landlock ABI version satisfies the policy's
/// minimum ABI requirement and ABI v4 TCP network confinement requirement.
/// Never downgrades `restrict_network: true` to filesystem-only Landlock.
pub fn validate_landlock_abi(policy: &LandlockPolicy, abi: u32) -> Result<(), String> {
    if abi < policy.min_abi_version {
        return Err(format!(
            "FAIL_CLOSED: host Landlock ABI {abi} is below required minimum {}",
            policy.min_abi_version
        ));
    }
    if policy.restrict_network && abi < MIN_LANDLOCK_NET_ABI_VERSION {
        return Err(format!(
            "FAIL_CLOSED: host Landlock ABI {abi} is below ABI {MIN_LANDLOCK_NET_ABI_VERSION} required for restrict_network TCP confinement"
        ));
    }
    Ok(())
}

/// Alias for [`validate_landlock_abi`] preserving compatibility with callers.
pub fn validate_landlock_abi_for_policy(policy: &LandlockPolicy, abi: u32) -> Result<(), String> {
    validate_landlock_abi(policy, abi)
}

/// Landlock ABI v1 filesystem read access rights (bits 0, 2, 3).
#[cfg(target_os = "linux")]
const ACCESS_FS_READ: u64 = (1 << 0) // EXECUTE
    | (1 << 2) // READ_FILE
    | (1 << 3); // READ_DIR

/// Landlock ABI v1 filesystem read-write access rights (bits 0..=12).
#[cfg(target_os = "linux")]
const ACCESS_FS_RW: u64 = (1 << 0)
    | (1 << 1) // WRITE_FILE
    | (1 << 2)
    | (1 << 3)
    | (1 << 4) // REMOVE_DIR
    | (1 << 5) // REMOVE_FILE
    | (1 << 6) // MAKE_CHAR
    | (1 << 7) // MAKE_DIR
    | (1 << 8) // MAKE_REG
    | (1 << 9) // MAKE_SOCK
    | (1 << 10) // MAKE_FIFO
    | (1 << 11) // MAKE_BLOCK
    | (1 << 12); // MAKE_SYM

/// Kernel UAPI `struct landlock_ruleset_attr` (ABI v4 layout with `handled_access_net`).
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
}

/// Build the kernel `LandlockRulesetAttr` and byte size for the given policy and host ABI.
/// Fails closed if `policy.restrict_network` is `true` and `abi < 4`.
#[cfg(target_os = "linux")]
pub fn build_landlock_ruleset_attr(
    policy: &LandlockPolicy,
    abi: u32,
) -> Result<(LandlockRulesetAttr, usize), String> {
    validate_landlock_abi(policy, abi)?;
    let handled_access_net = if policy.restrict_network {
        LANDLOCK_ACCESS_NET_TCP_ALL
    } else {
        0
    };
    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_FS_RW,
        handled_access_net,
    };
    let attr_size = if policy.restrict_network || abi >= MIN_LANDLOCK_NET_ABI_VERSION {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };
    Ok((attr, attr_size))
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(target_os = "linux")]
fn enforce_landlock_kernel(policy: &LandlockPolicy, abi: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    let (attr, attr_size) = build_landlock_ruleset_attr(policy, abi)?;
    // SAFETY: `attr` is a valid repr(C) LandlockRulesetAttr struct and `attr_size`
    // matches the detected kernel Landlock ABI (8 bytes for ABI 1..=3, 16 bytes for ABI >= 4).
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(format!(
            "FAIL_CLOSED: landlock_create_ruleset failed (abi={abi}): {}",
            std::io::Error::last_os_error()
        ));
    }
    let ruleset_fd = ruleset_fd as i32;

    let add_path_rule = |path: &Path, access: u64| -> Result<(), String> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("FAIL_CLOSED: invalid landlock path '{}'", path.display()))?;
        // SAFETY: `c_path` is a NUL-terminated path; O_PATH | O_CLOEXEC opens a path fd without following write semantics.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(format!(
                "FAIL_CLOSED: failed to open landlock path '{}': {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let path_attr = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        // SAFETY: `ruleset_fd` and `fd` are valid open fds; `path_attr` is valid repr(C).
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &path_attr as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        let err = std::io::Error::last_os_error();
        // SAFETY: closing our own freshly opened `fd`.
        unsafe { libc::close(fd) };
        if rc < 0 {
            return Err(format!(
                "FAIL_CLOSED: landlock_add_rule failed for '{}': {err}",
                path.display()
            ));
        }
        Ok(())
    };

    let mut rule_res = Ok(());
    for p in &policy.allowed_read_paths {
        if let Err(e) = add_path_rule(p, ACCESS_FS_READ) {
            rule_res = Err(e);
            break;
        }
    }
    if rule_res.is_ok() {
        for p in &policy.allowed_rw_paths {
            if let Err(e) = add_path_rule(p, ACCESS_FS_RW) {
                rule_res = Err(e);
                break;
            }
        }
    }
    if let Err(e) = rule_res {
        // SAFETY: closing our own ruleset fd on error.
        unsafe { libc::close(ruleset_fd) };
        return Err(e);
    }

    // SAFETY: PR_SET_NO_NEW_PRIVS is required by the kernel before landlock_restrict_self.
    let nnp_rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp_rc != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(ruleset_fd) };
        return Err(format!(
            "FAIL_CLOSED: prctl(PR_SET_NO_NEW_PRIVS) failed: {err}"
        ));
    }

    // SAFETY: `ruleset_fd` is a valid Landlock ruleset fd and NO_NEW_PRIVS is set.
    let restrict_rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    let restrict_err = std::io::Error::last_os_error();
    unsafe { libc::close(ruleset_fd) };
    if restrict_rc < 0 {
        return Err(format!(
            "FAIL_CLOSED: landlock_restrict_self failed: {restrict_err}"
        ));
    }
    Ok(())
}

/// Stream-compute the SHA-256 digest of a file and verify it in constant time
/// against an expected `sha256:<64 lowercase hex>` digest (fail-closed).
pub fn verify_file_sha256(path: &Path, expected_digest: &str) -> Result<String, String> {
    if !image_is_sha256_digest(expected_digest) {
        return Err(format!(
            "FAIL_CLOSED: expected SHA-256 digest for '{}' must be sha256:<64 lowercase hex>",
            path.display()
        ));
    }
    if !path.is_file() {
        return Err(format!(
            "FAIL_CLOSED: required image file not found at {}",
            path.display()
        ));
    }
    let mut file = File::open(path).map_err(|e| {
        format!(
            "FAIL_CLOSED: unable to open image '{}' for SHA-256 verification: {e}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed reading image '{}' for SHA-256 verification: {e}",
                path.display()
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
    let actual_bytes = actual.as_bytes();
    let expected_bytes = expected_digest.as_bytes();
    let mut diff = (actual_bytes.len() ^ expected_bytes.len()) as u8;
    for (a, b) in actual_bytes.iter().zip(expected_bytes.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(format!(
            "FAIL_CLOSED: SHA-256 digest mismatch for '{}': expected {expected_digest}, got {actual}",
            path.display()
        ));
    }
    Ok(actual)
}

/// Probe KVM device availability (read/write open and, on Linux `/dev/kvm`,
/// `KVM_GET_API_VERSION` ioctl returning version 12). Always fails closed.
pub fn probe_kvm_device(kvm_path: &Path) -> Result<(), String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm_path)
        .map_err(|e| {
            format!(
                "FAIL_CLOSED: KVM device '{}' is unavailable or inaccessible: {e}",
                kvm_path.display()
            )
        })?;
    #[cfg(target_os = "linux")]
    if kvm_path == Path::new(DEFAULT_KVM_DEVICE_PATH) {
        use std::os::unix::io::AsRawFd;
        // Linux UAPI `KVM_GET_API_VERSION` = _IO(KVMIO, 0x00) = 0xAE00; stable KVM API version is 12.
        const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
        const EXPECTED_KVM_API_VERSION: libc::c_int = 12;
        // SAFETY: `file.as_raw_fd()` is an open `/dev/kvm` descriptor and `KVM_GET_API_VERSION`
        // takes no pointer arguments.
        let version = unsafe { libc::ioctl(file.as_raw_fd(), KVM_GET_API_VERSION as libc::Ioctl) };
        if version != EXPECTED_KVM_API_VERSION {
            return Err(format!(
                "FAIL_CLOSED: /dev/kvm KVM_GET_API_VERSION returned {version} (expected {EXPECTED_KVM_API_VERSION}): {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    drop(file);
    Ok(())
}

/// Construct the Firecracker `jailer` command-line arguments enforcing non-root UID/GID,
/// strict seccomp level 2, and cgroup v2 resource limits matching `config/runtime-unified-contract.json`.
pub fn build_jailer_args(fc: &FirecrackerPolicy, vm_id: &str) -> Vec<String> {
    let memory_max_bytes = u64::from(fc.mem_size_mib) * 1024 * 1024;
    vec![
        "--id".into(),
        vm_id.into(),
        "--exec-file".into(),
        fc.firecracker_binary.to_string_lossy().into_owned(),
        "--uid".into(),
        fc.uid.to_string(),
        "--gid".into(),
        fc.gid.to_string(),
        "--cgroup-version".into(),
        "2".into(),
        "--cgroup".into(),
        format!("memory.max={memory_max_bytes}"),
        "--cgroup".into(),
        format!("memory.swap.max={FIRECRACKER_CGROUP_SWAP_MAX}"),
        "--cgroup".into(),
        format!("cpu.max={FIRECRACKER_CGROUP_CPU_MAX}"),
        "--cgroup".into(),
        format!("pids.max={FIRECRACKER_CGROUP_PIDS_MAX}"),
        "--".into(),
        "--seccomp-level".into(),
        "2".into(),
    ]
}

/// Verify guest kernel/rootfs SHA-256 digests, probe `kvm_path`, and spawn the
/// Firecracker `jailer` supervisor with strict seccomp level 2 and cgroup v2 limits.
pub fn enforce_firecracker_with_kvm_path(
    fc: &FirecrackerPolicy,
    kvm_path: &Path,
    lsms: Vec<String>,
    policy_digest: [u8; 32],
) -> Result<HostIsolationAttestation, String> {
    HostIsolationPolicy::FirecrackerMicroVm(fc.clone()).validate()?;
    if !fc.jailer_binary.is_file() {
        return Err(format!(
            "FAIL_CLOSED: Firecracker jailer binary not found at {}",
            fc.jailer_binary.display()
        ));
    }
    if !fc.firecracker_binary.is_file() {
        return Err(format!(
            "FAIL_CLOSED: Firecracker VMM binary not found at {}",
            fc.firecracker_binary.display()
        ));
    }
    let verified_kernel_sha256 =
        verify_file_sha256(&fc.kernel_image_path, &fc.kernel_image_sha256)?;
    let verified_rootfs_sha256 = verify_file_sha256(&fc.rootfs_path, &fc.rootfs_sha256)?;
    probe_kvm_device(kvm_path)?;

    let vm_id = format!("arkhe-{}", hex::encode(&policy_digest[..8]));
    let args = build_jailer_args(fc, &vm_id);
    let mut child = Command::new(&fc.jailer_binary)
        .args(&args)
        .spawn()
        .map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to spawn Firecracker jailer '{}': {e}",
                fc.jailer_binary.display()
            )
        })?;
    std::thread::sleep(std::time::Duration::from_millis(25));
    if let Some(status) = child.try_wait().map_err(|e| {
        format!("FAIL_CLOSED: failed to check Firecracker jailer process status: {e}")
    })? {
        if !status.success() {
            return Err(format!(
                "FAIL_CLOSED: Firecracker jailer exited immediately with status {status}"
            ));
        }
    }

    Ok(HostIsolationAttestation {
        backend: "firecracker-microvm".into(),
        enforced: true,
        kernel_lsm_list: lsms,
        landlock_abi_version: probe_landlock_abi(),
        policy_digest,
        network_restricted: true,
        jailer_pid: Some(child.id()),
        verified_kernel_sha256: Some(verified_kernel_sha256),
        verified_rootfs_sha256: Some(verified_rootfs_sha256),
        kvm_verified: true,
    })
}

/// Enforce the configured host isolation backend (Linux Landlock LSM or
/// Firecracker microVM jailer). Always fails closed if the policy is invalid,
/// the host kernel lacks the required Landlock ABI (ABI v4 when `restrict_network`
/// is enabled), guest image SHA-256 digests do not match, `/dev/kvm` is unavailable,
/// or the Firecracker `jailer` fails to launch.
pub fn enforce_host_isolation(
    policy: &HostIsolationPolicy,
) -> Result<HostIsolationAttestation, String> {
    policy.validate()?;
    let lsms = active_linux_lsms();
    let policy_digest = policy.digest();

    match policy {
        HostIsolationPolicy::LandlockLsm(ll) => {
            let abi = probe_landlock_abi().ok_or_else(|| {
                format!(
                    "FAIL_CLOSED: Linux Landlock LSM is not active on this host kernel (active LSMs: {:?})",
                    lsms
                )
            })?;
            validate_landlock_abi(ll, abi)?;
            #[cfg(target_os = "linux")]
            enforce_landlock_kernel(ll, abi)?;
            Ok(HostIsolationAttestation {
                backend: "landlock-lsm".into(),
                enforced: true,
                kernel_lsm_list: lsms,
                landlock_abi_version: Some(abi),
                policy_digest,
                network_restricted: ll.restrict_network,
                jailer_pid: None,
                verified_kernel_sha256: None,
                verified_rootfs_sha256: None,
                kvm_verified: false,
            })
        }
        HostIsolationPolicy::FirecrackerMicroVm(fc) => enforce_firecracker_with_kvm_path(
            fc,
            Path::new(DEFAULT_KVM_DEVICE_PATH),
            lsms,
            policy_digest,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_landlock_abi_rejects_below_v4_when_restrict_network_enabled() {
        let policy = LandlockPolicy {
            min_abi_version: 1,
            allowed_read_paths: vec![PathBuf::from("/etc")],
            allowed_rw_paths: vec![],
            restrict_network: true,
        };
        for abi in 1..MIN_LANDLOCK_NET_ABI_VERSION {
            let err = validate_landlock_abi(&policy, abi).unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED"),
                "expected FAIL_CLOSED for ABI {abi}, got: {err}"
            );
        }
        assert!(validate_landlock_abi(&policy, 4).is_ok());
        assert!(validate_landlock_abi(&policy, 5).is_ok());
    }

    #[test]
    fn validate_landlock_abi_allows_v1_to_v3_when_restrict_network_disabled() {
        let policy = LandlockPolicy {
            min_abi_version: 1,
            allowed_read_paths: vec![PathBuf::from("/etc")],
            allowed_rw_paths: vec![],
            restrict_network: false,
        };
        for abi in 1..=6 {
            assert!(validate_landlock_abi(&policy, abi).is_ok());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn build_landlock_ruleset_attr_matches_abi_size_and_net_flags() {
        assert_eq!(std::mem::size_of::<LandlockRulesetAttr>(), 16);
        assert_eq!(
            std::mem::offset_of!(LandlockRulesetAttr, handled_access_net),
            8
        );

        let net_policy = LandlockPolicy {
            min_abi_version: 1,
            allowed_read_paths: vec![],
            allowed_rw_paths: vec![],
            restrict_network: true,
        };
        for abi in 1..=3 {
            let err = build_landlock_ruleset_attr(&net_policy, abi).unwrap_err();
            assert!(err.contains("FAIL_CLOSED"));
        }
        let (attr_v4, size_v4) = build_landlock_ruleset_attr(&net_policy, 4).unwrap();
        assert_eq!(size_v4, 16);
        assert_eq!(attr_v4.handled_access_fs, ACCESS_FS_RW);
        assert_eq!(
            attr_v4.handled_access_net,
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        );

        let fs_only_policy = LandlockPolicy {
            min_abi_version: 1,
            allowed_read_paths: vec![],
            allowed_rw_paths: vec![],
            restrict_network: false,
        };
        for abi in 1..=3 {
            let (attr, size) = build_landlock_ruleset_attr(&fs_only_policy, abi).unwrap();
            assert_eq!(size, 8);
            assert_eq!(attr.handled_access_fs, ACCESS_FS_RW);
            assert_eq!(attr.handled_access_net, 0);
        }
        let (attr_v4_no_net, size_v4_no_net) =
            build_landlock_ruleset_attr(&fs_only_policy, 4).unwrap();
        assert_eq!(size_v4_no_net, 16);
        assert_eq!(attr_v4_no_net.handled_access_net, 0);
    }
}
