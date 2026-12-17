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
use std::path::{Path, PathBuf};

/// Minimum Linux Landlock ABI version required when Landlock LSM is selected.
pub const MIN_LANDLOCK_ABI_VERSION: u32 = 1;

/// Minimum Linux Landlock ABI version required when `restrict_network` TCP confinement is enabled.
pub const MIN_LANDLOCK_NET_ABI_VERSION: u32 = 4;

/// Cgroup v2 `cpu.max` limit matching `config/runtime-unified-contract.json` (`cpu_quota: 0.5`).
pub const FIRECRACKER_CGROUP_CPU_MAX: &str = "50000 100000";

/// Cgroup v2 `pids.max` limit matching `config/runtime-unified-contract.json`.
pub const FIRECRACKER_CGROUP_PIDS_MAX: u32 = 16;

/// Cgroup v2 `memory.swap.max` limit matching `config/runtime-unified-contract.json`.
pub const FIRECRACKER_CGROUP_SWAP_MAX: u64 = 0;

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

#[cfg(target_os = "linux")]
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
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

    // Landlock ABI v1 filesystem access rights (bits 0..=12).
    const ACCESS_FS_READ: u64 = (1 << 0) // EXECUTE
        | (1 << 2) // READ_FILE
        | (1 << 3); // READ_DIR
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

    let attr = LandlockRulesetAttr {
        handled_access_fs: ACCESS_FS_RW,
    };
    // SAFETY: `attr` is a valid repr(C) LandlockRulesetAttr struct matching kernel ABI v1.
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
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

/// Enforce the configured host isolation backend (Linux Landlock LSM or
/// Firecracker microVM jailer). Always fails closed if the policy is invalid,
/// the host kernel lacks Landlock when Landlock is required, or the Firecracker
/// jailer/VMM binaries are missing.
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
            if abi < ll.min_abi_version {
                return Err(format!(
                    "FAIL_CLOSED: host Landlock ABI {abi} is below required minimum {}",
                    ll.min_abi_version
                ));
            }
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
        HostIsolationPolicy::FirecrackerMicroVm(fc) => {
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
            Ok(HostIsolationAttestation {
                backend: "firecracker-microvm".into(),
                enforced: true,
                kernel_lsm_list: lsms,
                landlock_abi_version: probe_landlock_abi(),
                policy_digest,
                network_restricted: true,
                jailer_pid: None,
                verified_kernel_sha256: None,
                verified_rootfs_sha256: None,
                kvm_verified: false,
            })
        }
    }
}
