//! Hardware-attested Intel TDX TEE worker prover for confidential SPDX-2.3
//! compliance (`arkhe/spdx23-obligations/v2-tee`).
//!
//! Inside the TDX enclave, the worker:
//! 1. Verifies the governance-signed `SignedPolicyBundle` against the
//!    deployment `TrustStore` via `load_verified_license_policy`.
//! 2. Checks that the bundle digest, governance key pin, and policy version
//!    match the embedded `TeeLicenseConfig`.
//! 3. Verifies SBOM issuer Ed25519 signatures over `input.sbom_origin_message()`.
//! 4. Evaluates the bounded SPDX-2.3 document and artifact SHA-256 via
//!    `arkhe_verify_core::license::evaluate_spdx_document`.
//! 5. Commits the public journal digest into 64-byte TDX `report_data` via
//!    `arkhe_tee::derive_report_data` and obtains a hardware TDX DCAP quote.
//! 6. Returns a compact `TeeSpdxReceipt` without disclosing raw SBOM JSON or
//!    artifact bytes to `arkhe-kernel`.

use crate::{
    license_policy::{load_verified_license_policy, LicensePolicyLoadError},
    policy_bundle::{SignedPolicyBundle, TrustStore},
};
use arkhe_core::formal_proof::{
    LicenseInput, TeeSpdxCollateral, TeeSpdxPublicInputs, TeeSpdxReceipt, CHECKER_SPDX_V2_TEE,
};
use arkhe_tee::{derive_report_data, parse_tdx_quote};
use arkhe_verify_core::{
    license::{evaluate_spdx_document, verify_sbom_origin_signatures},
    spdx_tee::validate_tee_config,
};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Default Linux kernel `configfs-tsm` report directory (Linux >= 6.7).
pub const DEFAULT_CONFIGFS_TSM_REPORT_ROOT: &str = "/sys/kernel/config/tsm/report";
/// Alias for the default Linux `configfs-tsm` report directory.
pub const DEFAULT_CONFIGFS_TSM_REPORT_DIR: &str = DEFAULT_CONFIGFS_TSM_REPORT_ROOT;
/// Default Linux Intel TDX guest ioctl device path.
pub const DEFAULT_TDX_GUEST_DEVICE: &str = "/dev/tdx-guest";
/// Maximum Intel TDX DCAP quote size read from hardware interfaces (64 KiB).
pub const MAX_TDX_QUOTE_BYTES: usize = 64 * 1024;
static CONFIGFS_REPORT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Raw hardware TDX DCAP quote and optional bundled PCCS collateral returned
/// by a [`TdxQuoteProvider`].
#[derive(Debug, Clone)]
pub struct TdxQuoteAttestation {
    /// Raw binary Intel TDX DCAP quote (v4 or v5).
    pub raw_quote: Vec<u8>,
    /// Optional PCCS collateral bundled for offline deterministic verification.
    pub collateral: Option<TeeSpdxCollateral>,
}

/// Hardware quote generation interface implemented by the TDX enclave runtime
/// (e.g. Linux `/dev/tdx-guest` or `configfs-tsm`).
pub trait TdxQuoteProvider {
    /// Generate an Intel TDX DCAP quote binding the 64-byte `report_data`.
    fn attest_report_data(&self, report_data: [u8; 64]) -> Result<TdxQuoteAttestation, String>;
}

type CollateralFetcher =
    Arc<dyn Fn(&[u8]) -> Result<Option<TeeSpdxCollateral>, String> + Send + Sync>;

/// Production Linux `configfs-tsm` [`TdxQuoteProvider`] for Intel TDX guests.
///
/// Follows the Linux kernel `Documentation/ABI/testing/configfs-tsm` protocol:
/// 1. Creates a unique ephemeral directory under `report_root` (default
///    `/sys/kernel/config/tsm/report`).
/// 2. Verifies the kernel `provider` attribute identifies an Intel TDX backend
///    when present.
/// 3. Writes the 64-byte `report_data` to `inblob`.
/// 4. Reads the hardware-signed Intel TDX DCAP quote from `outblob` under a
///    strict 64 KiB cap and verifies `generation` consistency when exposed.
/// 5. Removes the ephemeral configfs report entry on drop.
#[derive(Clone)]
pub struct ConfigfsTsmTdxQuoteProvider {
    report_root: PathBuf,
    require_tdx_provider: bool,
    collateral_fetcher: Option<CollateralFetcher>,
}

impl std::fmt::Debug for ConfigfsTsmTdxQuoteProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigfsTsmTdxQuoteProvider")
            .field("report_root", &self.report_root)
            .field("require_tdx_provider", &self.require_tdx_provider)
            .field("has_collateral_fetcher", &self.collateral_fetcher.is_some())
            .finish()
    }
}

impl Default for ConfigfsTsmTdxQuoteProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigfsTsmTdxQuoteProvider {
    /// Construct a provider targeting the standard Linux `/sys/kernel/config/tsm/report` mount.
    pub fn new() -> Self {
        Self::with_report_root(DEFAULT_CONFIGFS_TSM_REPORT_ROOT)
    }

    /// Construct a provider targeting a custom `configfs-tsm` report root directory
    /// (useful for container bind-mounts or deterministic tests).
    pub fn with_report_root(report_root: impl Into<PathBuf>) -> Self {
        Self {
            report_root: report_root.into(),
            require_tdx_provider: true,
            collateral_fetcher: None,
        }
    }

    /// Attach an optional PCCS collateral fetcher invoked with the raw TDX quote bytes.
    pub fn with_collateral_fetcher(
        mut self,
        fetcher: impl Fn(&[u8]) -> Result<Option<TeeSpdxCollateral>, String> + Send + Sync + 'static,
    ) -> Self {
        self.collateral_fetcher = Some(Arc::new(fetcher));
        self
    }

    /// Returns the configured `configfs-tsm` report root path.
    pub fn report_root(&self) -> &Path {
        &self.report_root
    }
}

struct ConfigfsReportGuard {
    path: PathBuf,
    remove_recursively: bool,
}

impl Drop for ConfigfsReportGuard {
    fn drop(&mut self) {
        if self.remove_recursively {
            let _ = std::fs::remove_dir_all(&self.path);
        } else {
            // Real kernel configfs-tsm directories must be released via rmdir(2).
            let _ = std::fs::remove_dir(&self.path);
        }
    }
}

fn read_optional_trimmed(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text.trim().to_string())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("failed to read {}: {err}", path.display())),
    }
}

impl TdxQuoteProvider for ConfigfsTsmTdxQuoteProvider {
    fn attest_report_data(&self, report_data: [u8; 64]) -> Result<TdxQuoteAttestation, String> {
        if !self.report_root.is_dir() {
            return Err(format!(
                "configfs-tsm report root unavailable: {}",
                self.report_root.display()
            ));
        }

        let seq = CONFIGFS_REPORT_SEQ.fetch_add(1, Ordering::Relaxed);
        let entry_name = format!("arkhe-tdx-{}-{seq}", std::process::id());
        let entry_dir = self.report_root.join(entry_name);
        std::fs::create_dir(&entry_dir).map_err(|err| {
            format!(
                "failed to create configfs-tsm report entry {}: {err}",
                entry_dir.display()
            )
        })?;
        // Real Linux configfs lives under /sys/kernel/config and must be cleaned up via rmdir(2);
        // non-sysfs roots (e.g. test fixtures) may contain regular files created by tests.
        let remove_recursively = !self.report_root.starts_with("/sys/kernel/config");
        let _guard = ConfigfsReportGuard {
            path: entry_dir.clone(),
            remove_recursively,
        };
        self.attest_in_entry_dir(&entry_dir, report_data)
    }
}

impl ConfigfsTsmTdxQuoteProvider {
    fn attest_in_entry_dir(
        &self,
        entry_dir: &Path,
        report_data: [u8; 64],
    ) -> Result<TdxQuoteAttestation, String> {
        if let Some(provider_name) = read_optional_trimmed(&entry_dir.join("provider"))? {
            if self.require_tdx_provider && !provider_name.to_ascii_lowercase().contains("tdx") {
                return Err(format!(
                    "configfs-tsm provider '{}' is not an Intel TDX backend",
                    provider_name
                ));
            }
        }

        let initial_gen = match read_optional_trimmed(&entry_dir.join("generation"))? {
            Some(raw) if !raw.is_empty() => Some(
                raw.parse::<u64>()
                    .map_err(|err| format!("invalid configfs-tsm generation '{raw}': {err}"))?,
            ),
            _ => None,
        };

        let inblob_path = entry_dir.join("inblob");
        std::fs::write(&inblob_path, report_data).map_err(|err| {
            format!(
                "failed to write 64-byte report_data to {}: {err}",
                inblob_path.display()
            )
        })?;

        let outblob_path = entry_dir.join("outblob");
        let file = std::fs::File::open(&outblob_path).map_err(|err| {
            format!(
                "failed to open configfs-tsm outblob {}: {err}",
                outblob_path.display()
            )
        })?;
        let mut raw_quote = Vec::new();
        file.take(MAX_TDX_QUOTE_BYTES as u64 + 1)
            .read_to_end(&mut raw_quote)
            .map_err(|err| {
                format!(
                    "failed to read configfs-tsm outblob {}: {err}",
                    outblob_path.display()
                )
            })?;
        if raw_quote.is_empty() {
            return Err("configfs-tsm returned an empty TDX quote outblob".into());
        }
        if raw_quote.len() > MAX_TDX_QUOTE_BYTES {
            return Err(format!(
                "configfs-tsm outblob exceeds strict {MAX_TDX_QUOTE_BYTES}-byte cap"
            ));
        }

        if let Some(before) = initial_gen {
            let after_raw = read_optional_trimmed(&entry_dir.join("generation"))?
                .ok_or_else(|| "configfs-tsm generation attribute disappeared".to_string())?;
            let after = after_raw.parse::<u64>().map_err(|err| {
                format!("invalid post-read configfs-tsm generation '{after_raw}': {err}")
            })?;
            if after < before {
                return Err(format!(
                    "configfs-tsm generation regressed ({before} -> {after})"
                ));
            }
        }

        let collateral = match &self.collateral_fetcher {
            Some(fetcher) => fetcher(&raw_quote)?,
            None => None,
        };

        Ok(TdxQuoteAttestation {
            raw_quote,
            collateral,
        })
    }
}

/// Production Linux Intel TDX [`TdxQuoteProvider`].
///
/// Requests hardware DCAP quotes via Linux `configfs-tsm`
/// (`/sys/kernel/config/tsm/report`) with fallback to `/dev/tdx-guest` ioctl
/// when compiled with the `tdx-hardware` feature. Fails closed whenever
/// hardware attestation is unavailable or returns an empty/invalid quote.
#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct LinuxTdxQuoteProvider {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    tsm_report_dir: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    tdx_guest_device: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    collateral: Option<TeeSpdxCollateral>,
}

impl Default for LinuxTdxQuoteProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxTdxQuoteProvider {
    /// Construct a provider targeting standard Linux `configfs-tsm` and
    /// `/dev/tdx-guest` paths.
    pub fn new() -> Self {
        Self {
            tsm_report_dir: PathBuf::from(DEFAULT_CONFIGFS_TSM_REPORT_DIR),
            tdx_guest_device: PathBuf::from(DEFAULT_TDX_GUEST_DEVICE),
            collateral: None,
        }
    }

    /// Construct a provider with explicit filesystem paths (useful for
    /// containerized mounts or deterministic unit tests).
    pub fn with_paths(
        tsm_report_dir: impl Into<PathBuf>,
        tdx_guest_device: impl Into<PathBuf>,
    ) -> Self {
        Self {
            tsm_report_dir: tsm_report_dir.into(),
            tdx_guest_device: tdx_guest_device.into(),
            collateral: None,
        }
    }

    /// Attach optional pre-fetched PCCS collateral to returned attestations.
    pub fn with_collateral(mut self, collateral: TeeSpdxCollateral) -> Self {
        self.collateral = Some(collateral);
        self
    }

    #[cfg(target_os = "linux")]
    fn attest_via_configfs_tsm(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        struct TsmEntryGuard {
            path: PathBuf,
        }
        impl Drop for TsmEntryGuard {
            fn drop(&mut self) {
                // On real Linux configfs, rmdir removes the virtual entry;
                // fallback to remove_dir_all for test temp directories.
                if std::fs::remove_dir(&self.path).is_err() {
                    let _ = std::fs::remove_dir_all(&self.path);
                }
            }
        }

        let seq = CONFIGFS_REPORT_SEQ.fetch_add(1, Ordering::Relaxed);
        let entry_dir = self
            .tsm_report_dir
            .join(format!("arkhe-spdx-{}-{seq}", std::process::id()));
        std::fs::create_dir(&entry_dir).map_err(|e| {
            format!(
                "configfs-tsm: failed to create report entry {}: {e}",
                entry_dir.display()
            )
        })?;
        let _guard = TsmEntryGuard {
            path: entry_dir.clone(),
        };

        let inblob_path = entry_dir.join("inblob");
        std::fs::write(&inblob_path, report_data).map_err(|e| {
            format!(
                "configfs-tsm: failed to write 64-byte report_data to {}: {e}",
                inblob_path.display()
            )
        })?;

        Self::read_configfs_tsm_entry(&entry_dir)
    }

    #[cfg(target_os = "linux")]
    fn read_configfs_tsm_entry(entry_dir: &Path) -> Result<Vec<u8>, String> {
        let provider_path = entry_dir.join("provider");
        if provider_path.exists() {
            let provider = std::fs::read_to_string(&provider_path).map_err(|e| {
                format!(
                    "configfs-tsm: failed to read provider from {}: {e}",
                    provider_path.display()
                )
            })?;
            let trimmed = provider.trim();
            if !trimmed.is_empty() && !trimmed.to_ascii_lowercase().contains("tdx") {
                return Err(format!(
                    "configfs-tsm: unsupported non-TDX attestation provider '{trimmed}'"
                ));
            }
        }

        let outblob_path = entry_dir.join("outblob");
        let file = std::fs::File::open(&outblob_path).map_err(|e| {
            format!(
                "configfs-tsm: failed to open quote outblob {}: {e}",
                outblob_path.display()
            )
        })?;
        let mut raw_quote = Vec::new();
        file.take(MAX_TDX_QUOTE_BYTES as u64 + 1)
            .read_to_end(&mut raw_quote)
            .map_err(|e| {
                format!(
                    "configfs-tsm: failed to read quote outblob {}: {e}",
                    outblob_path.display()
                )
            })?;
        if raw_quote.is_empty() {
            return Err(format!(
                "configfs-tsm: empty quote returned from {}",
                outblob_path.display()
            ));
        }
        if raw_quote.len() > MAX_TDX_QUOTE_BYTES {
            return Err(format!(
                "configfs-tsm: quote size exceeds {MAX_TDX_QUOTE_BYTES} bytes"
            ));
        }
        Ok(raw_quote)
    }

    #[cfg(all(target_os = "linux", feature = "tdx-hardware"))]
    fn attest_via_tdx_guest_device(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        use std::os::unix::io::AsRawFd;

        const TDX_REPORT_LEN: usize = 1024;
        const TDX_QUOTE_HDR_LEN: usize = 24;
        const TDX_QUOTE_BUF_LEN: usize = TDX_QUOTE_HDR_LEN + 16 * 1024;

        // Linux UAPI `include/uapi/linux/tdx-guest.h`:
        // TDX_CMD_GET_REPORT0 = _IOWR('T', 1, struct tdx_report_req)
        // TDX_CMD_GET_QUOTE   = _IOR('T', 4, struct tdx_quote_req)
        const TDX_CMD_GET_REPORT0: libc::c_ulong =
            (3u64 << 30) | ((64u64 + TDX_REPORT_LEN as u64) << 16) | ((b'T' as u64) << 8) | 1u64;
        const TDX_CMD_GET_QUOTE: libc::c_ulong =
            (2u64 << 30) | (16u64 << 16) | ((b'T' as u64) << 8) | 4u64;

        #[repr(C)]
        struct TdxReportReq {
            reportdata: [u8; 64],
            tdreport: [u8; TDX_REPORT_LEN],
        }

        #[repr(C)]
        struct TdxQuoteReq {
            buf: u64,
            len: u64,
        }

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.tdx_guest_device)
            .map_err(|e| {
                format!(
                    "tdx-guest: failed to open {}: {e}",
                    self.tdx_guest_device.display()
                )
            })?;

        let mut report_req = TdxReportReq {
            reportdata: report_data,
            tdreport: [0u8; TDX_REPORT_LEN],
        };

        // SAFETY: `file` is a valid open descriptor for `/dev/tdx-guest` and
        // `report_req` is a live, aligned `#[repr(C)]` struct matching the
        // Linux UAPI `tdx_report_req` size encoded in `TDX_CMD_GET_REPORT0`.
        let ret = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                TDX_CMD_GET_REPORT0,
                &mut report_req as *mut TdxReportReq,
            )
        };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "tdx-guest: ioctl(TDX_CMD_GET_REPORT0) failed on {}: {err}",
                self.tdx_guest_device.display()
            ));
        }

        let mut quote_buf = vec![0u8; TDX_QUOTE_BUF_LEN];
        // struct tdx_quote_hdr: version=1 (u64 LE), status=0 (u64 LE),
        // in_len=1024 (u32 LE), out_len=0 (u32 LE), followed by tdreport.
        quote_buf[0..8].copy_from_slice(&1u64.to_le_bytes());
        quote_buf[8..16].copy_from_slice(&0u64.to_le_bytes());
        quote_buf[16..20].copy_from_slice(&(TDX_REPORT_LEN as u32).to_le_bytes());
        quote_buf[20..24].copy_from_slice(&0u32.to_le_bytes());
        quote_buf[TDX_QUOTE_HDR_LEN..TDX_QUOTE_HDR_LEN + TDX_REPORT_LEN]
            .copy_from_slice(&report_req.tdreport);

        let mut quote_req = TdxQuoteReq {
            buf: quote_buf.as_mut_ptr() as u64,
            len: quote_buf.len() as u64,
        };

        // SAFETY: `quote_buf` stays alive and pinned in place for the duration
        // of the ioctl, and `quote_req` matches the Linux UAPI `tdx_quote_req`
        // layout encoded in `TDX_CMD_GET_QUOTE`.
        let ret = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                TDX_CMD_GET_QUOTE,
                &mut quote_req as *mut TdxQuoteReq,
            )
        };
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "tdx-guest: ioctl(TDX_CMD_GET_QUOTE) failed on {}: {err}",
                self.tdx_guest_device.display()
            ));
        }

        let status = u64::from_le_bytes(quote_buf[8..16].try_into().unwrap());
        if status != 0 {
            return Err(format!(
                "tdx-guest: TDX_CMD_GET_QUOTE returned non-zero status {status:#x}"
            ));
        }
        let out_len = u32::from_le_bytes(quote_buf[20..24].try_into().unwrap()) as usize;
        if out_len == 0 || TDX_QUOTE_HDR_LEN + out_len > quote_buf.len() {
            return Err(format!(
                "tdx-guest: invalid quote out_len ({out_len} bytes)"
            ));
        }
        Ok(quote_buf[TDX_QUOTE_HDR_LEN..TDX_QUOTE_HDR_LEN + out_len].to_vec())
    }
}

impl TdxQuoteProvider for LinuxTdxQuoteProvider {
    fn attest_report_data(&self, report_data: [u8; 64]) -> Result<TdxQuoteAttestation, String> {
        #[cfg(target_os = "linux")]
        {
            if self.tsm_report_dir.is_dir() {
                let raw_quote = self.attest_via_configfs_tsm(report_data)?;
                return Ok(TdxQuoteAttestation {
                    raw_quote,
                    collateral: self.collateral.clone(),
                });
            }

            #[cfg(feature = "tdx-hardware")]
            {
                if self.tdx_guest_device.exists() {
                    let raw_quote = self.attest_via_tdx_guest_device(report_data)?;
                    return Ok(TdxQuoteAttestation {
                        raw_quote,
                        collateral: self.collateral.clone(),
                    });
                }
                Err(format!(
                    "Intel TDX hardware attestation unavailable: neither configfs-tsm ({}) nor TDX guest device ({}) exists",
                    self.tsm_report_dir.display(),
                    self.tdx_guest_device.display()
                ))
            }

            #[cfg(not(feature = "tdx-hardware"))]
            {
                if self.tdx_guest_device.exists() {
                    return Err(format!(
                        "Intel TDX configfs-tsm ({}) unavailable and {} ioctl fallback requires the `tdx-hardware` feature",
                        self.tsm_report_dir.display(),
                        self.tdx_guest_device.display()
                    ));
                }
                Err(format!(
                    "Intel TDX hardware attestation unavailable: neither configfs-tsm ({}) nor TDX guest device ({}) exists",
                    self.tsm_report_dir.display(),
                    self.tdx_guest_device.display()
                ))
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                report_data,
                &self.tsm_report_dir,
                &self.tdx_guest_device,
                &self.collateral,
            );
            Err("Intel TDX hardware attestation is only supported on Linux hosts".into())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TeeSpdxWorkerError {
    PolicyLoad(LicensePolicyLoadError),
    PolicyConfig(&'static str),
    SbomOrigin(&'static str),
    SpdxEvaluation(&'static str),
    QuoteGeneration(String),
    QuoteSelfCheck(String),
}

impl std::fmt::Display for TeeSpdxWorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyLoad(err) => write!(f, "governance policy bundle rejected: {err}"),
            Self::PolicyConfig(msg) => write!(f, "TEE license policy configuration error: {msg}"),
            Self::SbomOrigin(msg) => write!(f, "SBOM issuer signature verification failed: {msg}"),
            Self::SpdxEvaluation(msg) => write!(f, "SPDX-2.3 evaluation failed: {msg}"),
            Self::QuoteGeneration(msg) => write!(f, "TDX quote generation failed: {msg}"),
            Self::QuoteSelfCheck(msg) => write!(f, "TDX quote self-check failed: {msg}"),
        }
    }
}

impl std::error::Error for TeeSpdxWorkerError {}

/// Execute confidential SPDX-2.3 compliance evaluation inside a TDX-attested
/// worker and return a `TeeSpdxReceipt` without disclosing raw SBOM or
/// artifact bytes.
///
/// `policy_bundle` is the governance-signed `SignedPolicyBundle` (e.g.
/// `config/license-policy.signed.json`) verified via `load_verified_license_policy`;
/// `operator_policy` is the gate's `LicensePolicy` (`require_tee = true`) whose
/// `TeeLicenseConfig` pins `policy_bundle.digest()`, governance key, and enclave
/// measurements.
pub fn prove_spdx_in_tee(
    input: &LicenseInput,
    policy_bundle: &SignedPolicyBundle,
    operator_policy: &arkhe_core::formal_proof::LicensePolicy,
    trust_store: &TrustStore,
    current_version: u64,
    now_unix_secs: i64,
    quote_provider: &dyn TdxQuoteProvider,
) -> Result<TeeSpdxReceipt, TeeSpdxWorkerError> {
    // 1. Verify governance-signed SignedPolicyBundle under SignaturePolicy::Required.
    let (binding, gov_policy) =
        load_verified_license_policy(policy_bundle, trust_store, current_version, now_unix_secs)
            .map_err(TeeSpdxWorkerError::PolicyLoad)?;

    if !operator_policy.require_tee {
        return Err(TeeSpdxWorkerError::PolicyConfig(
            "policy does not enable require_tee",
        ));
    }
    if operator_policy.require_zk {
        return Err(TeeSpdxWorkerError::PolicyConfig(
            "policy cannot enable both require_zk and require_tee",
        ));
    }
    let tee_cfg = operator_policy
        .tee_config
        .as_ref()
        .ok_or(TeeSpdxWorkerError::PolicyConfig(
            "missing TeeLicenseConfig in policy",
        ))?;
    validate_tee_config(tee_cfg).map_err(TeeSpdxWorkerError::PolicyConfig)?;

    // 2. Verify governance trust pins match the verified SignedPolicyBundle and obligation table.
    if policy_bundle.digest() != tee_cfg.policy_bundle_digest {
        return Err(TeeSpdxWorkerError::PolicyConfig(
            "SignedPolicyBundle digest does not match TeeLicenseConfig.policy_bundle_digest",
        ));
    }
    if policy_bundle.key_id != tee_cfg.governance_key_id {
        return Err(TeeSpdxWorkerError::PolicyConfig(
            "SignedPolicyBundle key_id does not match TeeLicenseConfig.governance_key_id",
        ));
    }
    let trusted_key =
        trust_store
            .get(&policy_bundle.key_id)
            .ok_or(TeeSpdxWorkerError::PolicyConfig(
                "governance key_id missing from TrustStore",
            ))?;
    if trusted_key.to_bytes() != tee_cfg.governance_public_key {
        return Err(TeeSpdxWorkerError::PolicyConfig(
            "TrustStore key does not match TeeLicenseConfig.governance_public_key",
        ));
    }
    if binding.version < tee_cfg.min_policy_version {
        return Err(TeeSpdxWorkerError::PolicyConfig(
            "governance policy version below TeeLicenseConfig.min_policy_version",
        ));
    }
    if gov_policy.obligations != operator_policy.obligations
        || gov_policy.permitted_obligations != operator_policy.permitted_obligations
    {
        return Err(TeeSpdxWorkerError::PolicyConfig(
            "operator policy obligation table diverges from governance-signed bundle",
        ));
    }

    // 3. Verify SBOM issuer Ed25519 signatures against the governance-signed policy.
    verify_sbom_origin_signatures(input, &gov_policy).map_err(TeeSpdxWorkerError::SbomOrigin)?;

    // 4. Parse bounded SPDX-2.3 JSON, check artifact SHA-256, and evaluate license obligations.
    let output = evaluate_spdx_document(
        input,
        &gov_policy.obligations,
        &gov_policy.permitted_obligations,
    )
    .map_err(TeeSpdxWorkerError::SpdxEvaluation)?;

    let evaluated_at_unix_secs = u64::try_from(now_unix_secs).map_err(|_| {
        TeeSpdxWorkerError::PolicyConfig("negative evaluation timestamp is not allowed")
    })?;

    // 5. Construct public journal and bind its digest into 64-byte TDX report_data.
    let public_inputs = TeeSpdxPublicInputs {
        checker: CHECKER_SPDX_V2_TEE.into(),
        policy_digest: operator_policy.digest(),
        policy_bundle_digest: policy_bundle.digest(),
        governance_public_key: tee_cfg.governance_public_key,
        sbom_digest: output.sbom_digest,
        artifact_digest: output.artifact_digest,
        compatible: output.compatible,
        evaluated_at_unix_secs,
    };
    let journal_digest = public_inputs.digest();
    let report_data = derive_report_data(&journal_digest.0);

    // 6. Request hardware TDX DCAP quote binding report_data.
    let attestation = quote_provider
        .attest_report_data(report_data)
        .map_err(TeeSpdxWorkerError::QuoteGeneration)?;

    // 7. Self-check parsed quote metadata and report_data binding before returning.
    let metadata = parse_tdx_quote(&attestation.raw_quote)
        .map_err(|e| TeeSpdxWorkerError::QuoteSelfCheck(e.to_string()))?;
    if !metadata.report_data_matches(&journal_digest.0) {
        return Err(TeeSpdxWorkerError::QuoteSelfCheck(
            "generated TDX quote report_data does not match derived journal digest".into(),
        ));
    }

    Ok(TeeSpdxReceipt {
        public_inputs,
        journal_digest,
        tdx_quote_hex: hex::encode(&attestation.raw_quote),
        collateral: attestation.collateral,
        verified_at_unix_secs: evaluated_at_unix_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::license_policy::{adopted_obligation_table, sign_license_policy_bundle};
    use arkhe_core::formal_proof::{
        LicensePolicy, SbomIssuerSignature, TeeCollateralPolicy, TeeLicenseConfig,
        TeeMeasurementPin,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;

    fn build_synthetic_tdx_v4_quote(
        mr_td: [u8; 48],
        rtmrs: [[u8; 48]; 4],
        report_data: [u8; 64],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(1100);
        // Header (48 bytes)
        out.extend_from_slice(&4u16.to_le_bytes()); // version = 4
        out.extend_from_slice(&2u16.to_le_bytes()); // att_key_type = ECDSA-256-with-P-256
        out.extend_from_slice(&0x0000_0081u32.to_le_bytes()); // tee_type = TDX
        out.extend_from_slice(&0u16.to_le_bytes()); // qe_svn
        out.extend_from_slice(&0u16.to_le_bytes()); // pce_svn
        out.extend_from_slice(&[0u8; 16]); // qe_vendor_id
        out.extend_from_slice(&[0u8; 20]); // user_data
                                           // TDReport10 (584 bytes)
        out.extend_from_slice(&[0u8; 16]); // tee_tcb_svn
        out.extend_from_slice(&[0u8; 48]); // mr_seam
        out.extend_from_slice(&[0u8; 48]); // mr_signer_seam
        out.extend_from_slice(&[0u8; 8]); // seam_attributes
        out.extend_from_slice(&[0u8; 8]); // td_attributes
        out.extend_from_slice(&[0u8; 8]); // xfam
        out.extend_from_slice(&mr_td);
        out.extend_from_slice(&[0x10u8; 48]); // mr_config_id
        out.extend_from_slice(&[0x11u8; 48]); // mr_owner
        out.extend_from_slice(&[0x12u8; 48]); // mr_owner_config
        for r in rtmrs {
            out.extend_from_slice(&r);
        }
        out.extend_from_slice(&report_data);
        // AuthDataV4
        let mut qe_cert = Vec::new();
        qe_cert.extend_from_slice(&[0u8; 384]); // qe_report
        qe_cert.extend_from_slice(&[0u8; 64]); // qe_report_signature
        qe_cert.extend_from_slice(&0u16.to_le_bytes()); // qe_auth_data len = 0
        qe_cert.extend_from_slice(&5u16.to_le_bytes()); // inner cert_type = 5
        qe_cert.extend_from_slice(&0u32.to_le_bytes()); // inner cert body len = 0

        let mut auth = Vec::new();
        auth.extend_from_slice(&[0u8; 64]); // ecdsa_signature
        auth.extend_from_slice(&[0u8; 64]); // ecdsa_attestation_key
        auth.extend_from_slice(&6u16.to_le_bytes()); // cert_type = 6 (QE report cert data)
        auth.extend_from_slice(&(qe_cert.len() as u32).to_le_bytes());
        auth.extend_from_slice(&qe_cert);

        out.extend_from_slice(&(auth.len() as u32).to_le_bytes());
        out.extend_from_slice(&auth);
        out
    }

    struct StubQuoteProvider {
        mr_td: [u8; 48],
        rtmrs: [[u8; 48]; 4],
        corrupt_report_data: bool,
    }

    impl TdxQuoteProvider for StubQuoteProvider {
        fn attest_report_data(
            &self,
            mut report_data: [u8; 64],
        ) -> Result<TdxQuoteAttestation, String> {
            if self.corrupt_report_data {
                report_data[0] ^= 0xff;
            }
            Ok(TdxQuoteAttestation {
                raw_quote: build_synthetic_tdx_v4_quote(self.mr_td, self.rtmrs, report_data),
                collateral: None,
            })
        }
    }

    fn make_signed_input(artifact: &[u8], expr: &str, issuer_key: &SigningKey) -> LicenseInput {
        let checksum = hex::encode(arkhe_verify_core::hash::sha256(artifact));
        let spdx_json = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "confidential-supplier-sbom",
            "documentNamespace": "https://supplier.example/spdx/tee-1",
            "creationInfo": {
                "creators": ["Organization: Supplier Corp"],
                "created": "2026-12-13T00:00:00Z"
            },
            "documentDescribes": ["SPDXRef-root"],
            "packages": [{
                "SPDXID": "SPDXRef-root",
                "name": "secret-proprietary-pkg",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": false,
                "licenseConcluded": expr,
                "licenseDeclared": expr,
                "copyrightText": "Copyright 2026 Supplier Corp",
                "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}]
            }]
        })
        .to_string();
        let mut input = LicenseInput {
            spdx_json,
            artifact: artifact.to_vec(),
            sbom_signatures: vec![],
        };
        let sig = issuer_key.sign(&input.sbom_origin_message());
        input.sbom_signatures.push(SbomIssuerSignature {
            key_id: "supplier-sbom-issuer-v1".into(),
            signature_hex: hex::encode(sig.to_bytes()),
        });
        input
    }

    fn signed_tee_bundle(
        gov_key: &SigningKey,
        issuer_key: &SigningKey,
        mr_td: [u8; 48],
        rtmrs: [[u8; 48]; 4],
    ) -> (SignedPolicyBundle, LicensePolicy, TrustStore) {
        let mut trust = TrustStore::new();
        trust.insert_signing("gov-tee-root-v1", gov_key).unwrap();
        let (obligations, permitted_obligations) = adopted_obligation_table();

        let gov_policy = LicensePolicy {
            version: 1,
            obligations: obligations.clone(),
            permitted_obligations: permitted_obligations.clone(),
            require_zk: false,
            zk_config: None,
            require_tee: false,
            tee_config: None,
            trusted_sbom_issuers: BTreeMap::from([(
                "supplier-sbom-issuer-v1".into(),
                issuer_key.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        let bundle = sign_license_policy_bundle(
            &gov_policy,
            1,
            1,
            "arkhe-governance",
            "gov-tee-root-v1",
            1_000,
            2_000,
            gov_key,
        )
        .unwrap();

        let operator_policy = LicensePolicy {
            version: 1,
            obligations,
            permitted_obligations,
            require_zk: false,
            zk_config: None,
            require_tee: true,
            tee_config: Some(TeeLicenseConfig {
                pinned_measurements: vec![TeeMeasurementPin {
                    mr_td_hex: hex::encode(mr_td),
                    rtmrs_hex: [
                        Some(hex::encode(rtmrs[0])),
                        Some(hex::encode(rtmrs[1])),
                        None,
                        None,
                    ],
                }],
                collateral_policy: TeeCollateralPolicy::StrictLivePccs,
                max_collateral_ttl_secs: 86_400,
                governance_public_key: gov_key.verifying_key().to_bytes(),
                governance_key_id: "gov-tee-root-v1".into(),
                policy_bundle_digest: bundle.digest(),
                min_policy_version: 1,
                allowed_tcb_statuses: vec!["UpToDate".into()],
            }),
            trusted_sbom_issuers: BTreeMap::from([(
                "supplier-sbom-issuer-v1".into(),
                issuer_key.verifying_key().to_bytes(),
            )]),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        (bundle, operator_policy, trust)
    }

    #[test]
    fn prove_spdx_in_tee_binds_report_data_without_disclosing_sbom() {
        let gov_key = SigningKey::from_bytes(&[61u8; 32]);
        let issuer_key = SigningKey::from_bytes(&[62u8; 32]);
        let mr_td = [0xaau8; 48];
        let rtmrs = [[0x11u8; 48], [0x22u8; 48], [0x33u8; 48], [0x44u8; 48]];
        let (bundle, operator_policy, trust) =
            signed_tee_bundle(&gov_key, &issuer_key, mr_td, rtmrs);

        let artifact = b"TOP-SECRET-SUPPLIER-BINARY-PAYLOAD";
        let input = make_signed_input(artifact, "MIT AND Apache-2.0", &issuer_key);
        let provider = StubQuoteProvider {
            mr_td,
            rtmrs,
            corrupt_report_data: false,
        };

        let receipt = prove_spdx_in_tee(
            &input,
            &bundle,
            &operator_policy,
            &trust,
            1,
            1_500,
            &provider,
        )
        .unwrap();
        assert_eq!(receipt.public_inputs.checker, CHECKER_SPDX_V2_TEE);
        assert!(receipt.public_inputs.compatible);
        assert_eq!(receipt.journal_digest, receipt.public_inputs.digest());

        let raw_quote = hex::decode(&receipt.tdx_quote_hex).unwrap();
        let meta = parse_tdx_quote(&raw_quote).unwrap();
        assert!(meta.report_data_matches(&receipt.journal_digest.0));
        assert_eq!(meta.mr_td.as_bytes(), &mr_td);

        // Non-disclosure check: serialized receipt never contains raw SBOM or artifact bytes.
        let serialized = serde_json::to_string(&receipt).unwrap();
        assert!(!serialized.contains("confidential-supplier-sbom"));
        assert!(!serialized.contains("secret-proprietary-pkg"));
        assert!(!serialized.contains("TOP-SECRET-SUPPLIER-BINARY-PAYLOAD"));

        // Faulty quote provider returning tampered report_data is rejected.
        let bad_provider = StubQuoteProvider {
            mr_td,
            rtmrs,
            corrupt_report_data: true,
        };
        assert!(matches!(
            prove_spdx_in_tee(
                &input,
                &bundle,
                &operator_policy,
                &trust,
                1,
                1_500,
                &bad_provider,
            ),
            Err(TeeSpdxWorkerError::QuoteSelfCheck(_))
        ));

        // Disallowed license rejected inside enclave.
        let gpl_input = make_signed_input(artifact, "GPL-3.0-only", &issuer_key);
        assert!(matches!(
            prove_spdx_in_tee(
                &gpl_input,
                &bundle,
                &operator_policy,
                &trust,
                1,
                1_500,
                &provider,
            ),
            Err(TeeSpdxWorkerError::SpdxEvaluation(_))
        ));

        // Missing SBOM issuer signature rejected.
        let mut unsigned_input = input.clone();
        unsigned_input.sbom_signatures.clear();
        assert!(matches!(
            prove_spdx_in_tee(
                &unsigned_input,
                &bundle,
                &operator_policy,
                &trust,
                1,
                1_500,
                &provider,
            ),
            Err(TeeSpdxWorkerError::SbomOrigin(_))
        ));

        // Tampered SignedPolicyBundle rejected.
        let mut tampered_bundle = bundle;
        tampered_bundle.version = 99;
        assert!(matches!(
            prove_spdx_in_tee(
                &input,
                &tampered_bundle,
                &operator_policy,
                &trust,
                1,
                1_500,
                &provider,
            ),
            Err(TeeSpdxWorkerError::PolicyLoad(_))
        ));
    }

    #[test]
    fn linux_tdx_quote_provider_fails_closed_when_hardware_unavailable() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-tdx-provider-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let provider = LinuxTdxQuoteProvider::with_paths(
            dir.join("missing-tsm-report"),
            dir.join("missing-tdx-guest"),
        );

        let err = provider.attest_report_data([0x42u8; 64]).unwrap_err();
        assert!(
            err.contains("configfs-tsm") || err.contains("only supported on Linux"),
            "unexpected error: {err}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tdx_quote_provider_configfs_tsm_error_and_quote_binding_paths() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-tdx-provider-tsm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Missing outblob in configfs-tsm fails closed and cleans up the temp entry dir.
        let tsm_dir = dir.join("tsm-report");
        std::fs::create_dir_all(&tsm_dir).unwrap();
        let provider = LinuxTdxQuoteProvider::with_paths(&tsm_dir, dir.join("no-tdx-guest"));
        let err = provider.attest_report_data([0x55u8; 64]).unwrap_err();
        assert!(err.contains("outblob"), "unexpected error: {err}");
        assert_eq!(
            std::fs::read_dir(&tsm_dir).unwrap().count(),
            0,
            "temporary configfs-tsm entry directory must be cleaned up on error"
        );

        // 2. Non-TDX provider entry is rejected fail-closed.
        let non_tdx_entry = dir.join("entry-sev");
        std::fs::create_dir_all(&non_tdx_entry).unwrap();
        std::fs::write(non_tdx_entry.join("provider"), "sev_guest\n").unwrap();
        std::fs::write(non_tdx_entry.join("outblob"), b"dummy").unwrap();
        let err = LinuxTdxQuoteProvider::read_configfs_tsm_entry(&non_tdx_entry).unwrap_err();
        assert!(err.contains("non-TDX"), "unexpected error: {err}");

        // 3. Empty outblob is rejected fail-closed.
        let empty_entry = dir.join("entry-empty");
        std::fs::create_dir_all(&empty_entry).unwrap();
        std::fs::write(empty_entry.join("provider"), "tdx_guest\n").unwrap();
        std::fs::write(empty_entry.join("outblob"), b"").unwrap();
        let err = LinuxTdxQuoteProvider::read_configfs_tsm_entry(&empty_entry).unwrap_err();
        assert!(err.contains("empty quote"), "unexpected error: {err}");

        // 4. Valid TDX quote entry parses and binds report_data to journal_digest.
        let mr_td = [0xbbu8; 48];
        let rtmrs = [[0x10u8; 48], [0x20u8; 48], [0x30u8; 48], [0x40u8; 48]];
        let journal_digest = [0x77u8; 32];
        let report_data = derive_report_data(&journal_digest);
        let synthetic_quote = build_synthetic_tdx_v4_quote(mr_td, rtmrs, report_data);

        let valid_entry = dir.join("entry-tdx-valid");
        std::fs::create_dir_all(&valid_entry).unwrap();
        std::fs::write(valid_entry.join("provider"), "tdx_guest\n").unwrap();
        std::fs::write(valid_entry.join("outblob"), &synthetic_quote).unwrap();

        let read_quote = LinuxTdxQuoteProvider::read_configfs_tsm_entry(&valid_entry).unwrap();
        assert_eq!(read_quote, synthetic_quote);
        let meta = parse_tdx_quote(&read_quote).unwrap();
        assert!(meta.report_data_matches(&journal_digest));
        assert_eq!(meta.mr_td.as_bytes(), &mr_td);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn configfs_tsm_provider_fails_closed_when_root_or_outblob_missing() {
        let missing_root = std::env::temp_dir().join(format!(
            "arkhe-configfs-missing-{}-{}",
            std::process::id(),
            CONFIGFS_REPORT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let provider = ConfigfsTsmTdxQuoteProvider::with_report_root(&missing_root);
        let err = provider.attest_report_data([0x11u8; 64]).unwrap_err();
        assert!(err.contains("configfs-tsm report root unavailable"));

        // Existing root without kernel outblob writer fails closed and cleans up entry dir.
        let empty_root = std::env::temp_dir().join(format!(
            "arkhe-configfs-empty-{}-{}",
            std::process::id(),
            CONFIGFS_REPORT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&empty_root).unwrap();
        let provider = ConfigfsTsmTdxQuoteProvider::with_report_root(&empty_root);
        let err = provider.attest_report_data([0x22u8; 64]).unwrap_err();
        assert!(err.contains("outblob"));
        assert_eq!(std::fs::read_dir(&empty_root).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&empty_root);
    }

    #[test]
    fn configfs_tsm_provider_reads_quote_and_rejects_non_tdx_provider_or_empty_outblob() {
        let entry_dir = std::env::temp_dir().join(format!(
            "arkhe-configfs-entry-{}-{}",
            std::process::id(),
            CONFIGFS_REPORT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&entry_dir).unwrap();

        let mr_td = [0xbbu8; 48];
        let rtmrs = [[0x01u8; 48], [0x02u8; 48], [0x03u8; 48], [0x04u8; 48]];
        let report_data = [0x5au8; 64];
        let expected_quote = build_synthetic_tdx_v4_quote(mr_td, rtmrs, report_data);

        // Valid TDX configfs-tsm entry succeeds and invokes optional collateral fetcher.
        std::fs::write(entry_dir.join("provider"), "tdx_guest\n").unwrap();
        std::fs::write(entry_dir.join("generation"), "1\n").unwrap();
        std::fs::write(entry_dir.join("outblob"), &expected_quote).unwrap();

        let provider = ConfigfsTsmTdxQuoteProvider::with_report_root(&entry_dir)
            .with_collateral_fetcher(|raw| {
                assert!(!raw.is_empty());
                Ok(Some(TeeSpdxCollateral {
                    collateral_json: "{}".into(),
                    fetched_at_unix_us: 1_700_000_000_000_000,
                    pccs_url: Some("https://pccs.example/sgx/certification/v4".into()),
                }))
            });
        let att = provider
            .attest_in_entry_dir(&entry_dir, report_data)
            .expect("valid configfs-tsm entry must succeed");
        assert_eq!(att.raw_quote, expected_quote);
        assert!(att.collateral.is_some());
        assert_eq!(
            std::fs::read(entry_dir.join("inblob")).unwrap(),
            report_data
        );

        // Non-TDX provider (e.g. sev_guest) is rejected fail-closed.
        std::fs::write(entry_dir.join("provider"), "sev_guest\n").unwrap();
        let err = provider
            .attest_in_entry_dir(&entry_dir, report_data)
            .unwrap_err();
        assert!(err.contains("not an Intel TDX backend"));

        // Empty outblob is rejected fail-closed.
        std::fs::write(entry_dir.join("provider"), "tdx_guest\n").unwrap();
        std::fs::write(entry_dir.join("outblob"), b"").unwrap();
        let err = provider
            .attest_in_entry_dir(&entry_dir, report_data)
            .unwrap_err();
        assert!(err.contains("empty TDX quote outblob"));

        // Oversized outblob (> 64 KiB) is rejected fail-closed.
        std::fs::write(
            entry_dir.join("outblob"),
            vec![0u8; MAX_TDX_QUOTE_BYTES + 1],
        )
        .unwrap();
        let err = provider
            .attest_in_entry_dir(&entry_dir, report_data)
            .unwrap_err();
        assert!(err.contains("exceeds strict"));

        // Default constructor targets Linux /sys/kernel/config/tsm/report.
        let default_provider = ConfigfsTsmTdxQuoteProvider::new();
        assert_eq!(
            default_provider.report_root(),
            Path::new(DEFAULT_CONFIGFS_TSM_REPORT_ROOT)
        );

        let _ = std::fs::remove_dir_all(&entry_dir);
    }
}
