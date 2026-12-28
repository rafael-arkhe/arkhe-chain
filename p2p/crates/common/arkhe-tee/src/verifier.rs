//! Quote verification: collateral acquisition, cache fallback, and the real
//! `dcap-qvl` one-shot verification call.
//!
//! The flow is
//!
//! ```text
//! CollateralClient::with_default_http(pccs_url).fetch(quote)   -- live PCCS
//!         |                                             (on any failure)
//!         +--> load_newest(cache_dir)                      -- local cache
//!                     |
//!                     v
//!   dcap_qvl::verify::verify(quote, collateral, now_secs)
//! ```
//!
//! Both `CollateralClient` and `verify::verify` are `dcap-qvl` 0.6.3's actual
//! public API; there is no free-standing `get_collateral(url, quote, timeout)`
//! function and none is used here.
//!
//! Degradation is always declared: collateral that did not come from a live PCCS
//! fetch yields `degraded = true` and a source of `local-cache`, never `pccs`
//! (invariant `TEE-03`).

use std::future::Future;
use std::path::PathBuf;
#[cfg(feature = "pccs")]
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "pccs")]
use dcap_qvl::collateral::CollateralClient;
use dcap_qvl::QuoteCollateralV3;
use serde::{Deserialize, Serialize};

use crate::collateral_cache::{
    self, CachedCollateral, CollateralSource, CollateralValidity, DEFAULT_COLLATERAL_TTL,
};
use crate::error::{TeeError, TeeResult};
use crate::quote_meta::{parse_tdx_quote, TdReportKind, TdxQuoteMetadata};
use crate::report_data::derive_report_data;
use crate::types::ReportData64;

/// Default PCCS base URL used when none is given, re-exported from `dcap-qvl`.
#[cfg(feature = "pccs")]
pub const DEFAULT_PCCS_URL: &str = dcap_qvl::PHALA_PCCS_URL;

/// Default PCCS base URL used when none is given.
///
/// Without the `pccs` feature `dcap_qvl::PHALA_PCCS_URL` is not compiled in, so
/// the same value is spelled out here; a test asserts the two agree whenever
/// both are available.
#[cfg(not(feature = "pccs"))]
pub const DEFAULT_PCCS_URL: &str = "https://pccs.phala.network";

/// Default network timeout for a collateral fetch.
pub const DEFAULT_NETWORK_TIMEOUT: Duration = Duration::from_secs(30);

/// Which collateral was used, and how trustworthy its provenance is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollateralDecision {
    /// The collateral itself, together with its fetch time and provenance.
    pub cached: CachedCollateral,
    /// Freshness classification against the configured TTL.
    pub validity: CollateralValidity,
    /// Age of the collateral at decision time.
    pub age: Duration,
    /// True whenever the collateral did not come from a live PCCS fetch.
    pub degraded: bool,
    /// Why the live PCCS fetch was not used, when it failed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub network_error: Option<String>,
    /// Why freshly fetched collateral could not be persisted, when that failed.
    /// A cache-write failure never fails verification.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cache_write_error: Option<String>,
}

impl CollateralDecision {
    /// The collateral payload handed to the verifier.
    pub fn collateral(&self) -> &QuoteCollateralV3 {
        &self.cached.collateral
    }

    /// Provenance of the collateral used.
    pub fn source(&self) -> &CollateralSource {
        &self.cached.source
    }
}

/// Policy governing how [`select_collateral_with_policy`] and [`TdxVerifier`]
/// handle cached collateral whose age exceeds the configured TTL
/// (`CollateralValidity::StaleCache`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollateralPolicy {
    /// Fail closed with [`TeeError::StaleCollateralRejected`] whenever the
    /// live PCCS fetch fails and the local cache entry is past its TTL.
    /// This is the safe default for production verifiers.
    #[default]
    FailClosedOnStale,
    /// Explicit opt-in for audited offline/degraded flows: allow a
    /// [`CollateralValidity::StaleCache`] entry when the live PCCS fetch fails,
    /// while preserving `degraded = true` and `TEE-03`.
    AllowStaleDegraded,
}

/// Choose between a live fetch and a cached entry under an explicit
/// [`CollateralPolicy`]. Pure, so the fallback policy is testable without a
/// network or a TDX host.
///
/// A successful live fetch always wins. Otherwise the cached entry is checked
/// against `ttl`:
/// - `CollateralValidity::LocalCache` (within TTL) is accepted with `degraded: true`.
/// - `CollateralValidity::StaleCache` (past TTL) fails closed with
///   [`TeeError::StaleCollateralRejected`] under [`CollateralPolicy::FailClosedOnStale`],
///   and is accepted with `degraded: true` only under [`CollateralPolicy::AllowStaleDegraded`].
/// - With neither available the call fails closed with [`TeeError::NoCollateralAvailable`].
pub fn select_collateral_with_policy(
    network: Result<CachedCollateral, String>,
    cache: Option<CachedCollateral>,
    ttl: Duration,
    now_unix_us: u64,
    policy: CollateralPolicy,
) -> TeeResult<CollateralDecision> {
    match network {
        Ok(entry) => Ok(CollateralDecision {
            validity: entry.validity(ttl, now_unix_us),
            age: entry.age_at(now_unix_us),
            degraded: false,
            network_error: None,
            cache_write_error: None,
            cached: entry,
        }),
        Err(network_error) => match cache {
            Some(entry) => {
                let validity = entry.validity(ttl, now_unix_us);
                let age = entry.age_at(now_unix_us);
                if validity == CollateralValidity::StaleCache
                    && policy == CollateralPolicy::FailClosedOnStale
                {
                    return Err(TeeError::StaleCollateralRejected {
                        age_secs: age.as_secs(),
                        ttl_secs: ttl.as_secs(),
                        network_error,
                    });
                }
                Ok(CollateralDecision {
                    validity,
                    age,
                    degraded: true,
                    network_error: Some(network_error),
                    cache_write_error: None,
                    cached: entry,
                })
            }
            None => Err(TeeError::NoCollateralAvailable {
                reason: format!(
                    "live PCCS fetch failed ({network_error}) and no cached collateral was found"
                ),
            }),
        },
    }
}

/// Choose between a live fetch and a cached entry using the default fail-closed
/// policy ([`CollateralPolicy::FailClosedOnStale`]).
///
/// A successful live fetch always wins. A fresh local cache entry (within TTL)
/// is used with `degraded: true`. A stale local cache entry is rejected with
/// [`TeeError::StaleCollateralRejected`]. With neither available the call fails
/// closed with [`TeeError::NoCollateralAvailable`].
pub fn select_collateral(
    network: Result<CachedCollateral, String>,
    cache: Option<CachedCollateral>,
    ttl: Duration,
    now_unix_us: u64,
) -> TeeResult<CollateralDecision> {
    select_collateral_with_policy(
        network,
        cache,
        ttl,
        now_unix_us,
        CollateralPolicy::FailClosedOnStale,
    )
}

/// The outcome of a successful verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuoteVerification {
    /// True when `dcap_qvl::verify::verify` accepted the quote.
    ///
    /// This means the signature chain and the TCB policy were accepted — it does
    /// *not* mean the platform is up to date. Read [`Self::tcb_status`] for that.
    pub valid: bool,
    /// `report_data` read from the verified report.
    pub report_data: ReportData64,
    /// TCB status returned by the verifier, e.g. `UpToDate` or `OutOfDate`.
    pub tcb_status: String,
    /// Advisory IDs attached to the verification result.
    pub advisory_ids: Vec<String>,
    /// Quoting-enclave TCB status.
    pub qe_status: String,
    /// Platform TCB status.
    pub platform_status: String,
    /// Quote format version that was verified.
    pub quote_version: u16,
    /// Which TD report body the quote carried.
    pub report_kind: TdReportKind,
    /// Where the collateral came from.
    pub collateral_source: CollateralSource,
    /// Age of the collateral when the decision was made.
    pub collateral_age: Duration,
    /// Freshness classification of the collateral.
    pub collateral_validity: CollateralValidity,
    /// True when the collateral did not come from a live PCCS fetch.
    pub degraded: bool,
    /// When verification completed, in microseconds since the Unix epoch.
    pub verified_at_unix_us: u64,
}

impl QuoteVerification {
    /// True when the quote's `report_data` is the value derived from `payload`.
    pub fn report_data_matches(&self, payload: &[u8]) -> bool {
        self.report_data.as_bytes() == &derive_report_data(payload)
    }

    /// Verification time rendered as RFC 3339, when representable.
    pub fn verified_at_rfc3339(&self) -> Option<String> {
        crate::unix_us_to_rfc3339(self.verified_at_unix_us)
    }
}

/// A TDX quote verifier bound to one PCCS URL and one cache policy.
#[derive(Clone)]
pub struct TdxVerifier {
    pccs_url: String,
    cache_dir: Option<PathBuf>,
    collateral_ttl: Duration,
    network_timeout: Duration,
    collateral_policy: CollateralPolicy,
    #[cfg(feature = "pccs")]
    http_client: Arc<Mutex<Option<CollateralClient>>>,
}

impl std::fmt::Debug for TdxVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("TdxVerifier");
        s.field("pccs_url", &self.pccs_url)
            .field("cache_dir", &self.cache_dir)
            .field("collateral_ttl", &self.collateral_ttl)
            .field("network_timeout", &self.network_timeout);
        #[cfg(feature = "pccs")]
        {
            let initialized = self
                .http_client
                .lock()
                .map(|guard| guard.is_some())
                .unwrap_or(false);
            s.field("http_client_initialized", &initialized);
        }
        s.finish()
    }
}

impl TdxVerifier {
    /// Build a verifier.
    ///
    /// A `network_timeout` of zero disables the network path: the fetch times out
    /// immediately and every verification is served from the cache. That is a
    /// supported way to run strictly offline.
    pub fn new(
        pccs_url: impl Into<String>,
        cache_dir: Option<PathBuf>,
        collateral_ttl: Duration,
        network_timeout: Duration,
    ) -> Self {
        Self {
            pccs_url: pccs_url.into(),
            cache_dir,
            collateral_ttl,
            network_timeout,
            collateral_policy: CollateralPolicy::FailClosedOnStale,
            #[cfg(feature = "pccs")]
            http_client: Arc::new(Mutex::new(None)),
        }
    }

    /// A verifier with `dcap-qvl`'s default PCCS URL, a 24-hour TTL, a 30-second
    /// timeout, and no cache directory.
    pub fn production() -> Self {
        Self::new(
            DEFAULT_PCCS_URL,
            None,
            DEFAULT_COLLATERAL_TTL,
            DEFAULT_NETWORK_TIMEOUT,
        )
    }

    /// Use `dir` as the collateral cache directory.
    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    /// Override the collateral TTL.
    pub fn with_collateral_ttl(mut self, ttl: Duration) -> Self {
        self.collateral_ttl = ttl;
        self
    }

    /// Override the network timeout. Zero disables the network path.
    pub fn with_network_timeout(mut self, timeout: Duration) -> Self {
        self.network_timeout = timeout;
        self
    }

    /// Override the stale-collateral policy. Defaults to
    /// [`CollateralPolicy::FailClosedOnStale`]; opt in explicitly with
    /// [`CollateralPolicy::AllowStaleDegraded`] for audited offline degraded mode.
    pub fn with_collateral_policy(mut self, policy: CollateralPolicy) -> Self {
        self.collateral_policy = policy;
        self
    }

    /// Configured stale-collateral policy.
    pub fn collateral_policy(&self) -> CollateralPolicy {
        self.collateral_policy
    }

    /// PCCS base URL in use.
    pub fn pccs_url(&self) -> &str {
        &self.pccs_url
    }

    /// Configured cache directory, if any.
    pub fn cache_dir(&self) -> Option<&PathBuf> {
        self.cache_dir.as_ref()
    }

    /// Configured collateral TTL.
    pub fn collateral_ttl(&self) -> Duration {
        self.collateral_ttl
    }

    /// Configured network timeout.
    pub fn network_timeout(&self) -> Duration {
        self.network_timeout
    }

    /// True when the network path is disabled by a zero timeout.
    pub fn is_offline_forced(&self) -> bool {
        self.network_timeout.is_zero()
    }

    /// Return the shared lazily initialized `CollateralClient`, building it on
    /// first live use and cloning the `Arc`-backed handle before releasing the
    /// mutex.
    #[cfg(feature = "pccs")]
    fn http_client(&self) -> TeeResult<CollateralClient> {
        let mut guard = self
            .http_client
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(client) = guard.as_ref() {
            return Ok(client.clone());
        }
        let client = CollateralClient::with_default_http(self.pccs_url.clone()).map_err(|e| {
            TeeError::CollateralFetch {
                pccs_url: self.pccs_url.clone(),
                reason: format!("could not build an HTTP client for the PCCS: {e:#}"),
            }
        })?;
        *guard = Some(client.clone());
        Ok(client)
    }

    /// Fetch collateral straight from the PCCS.
    ///
    /// Reuses a lazily initialized `CollateralClient::with_default_http` across
    /// calls and clones, wrapped in a timeout so the configured
    /// `network_timeout` is enforced (the client builds its own HTTP client
    /// with a fixed 180-second timeout that callers cannot override).
    ///
    /// Compiled only with the `pccs` feature; see [`Self::fetch_collateral`] for
    /// the offline build.
    #[cfg(feature = "pccs")]
    pub async fn fetch_collateral(
        &self,
        raw_quote: &[u8],
        now_unix_us: u64,
    ) -> TeeResult<CachedCollateral> {
        if self.is_offline_forced() {
            return Err(TeeError::CollateralFetch {
                pccs_url: self.pccs_url.clone(),
                reason: format!("timed out after {:?}", self.network_timeout),
            });
        }

        let client = self.http_client()?;

        let collateral = tokio::time::timeout(self.network_timeout, client.fetch(raw_quote))
            .await
            .map_err(|_| TeeError::CollateralFetch {
                pccs_url: self.pccs_url.clone(),
                reason: format!("timed out after {:?}", self.network_timeout),
            })?
            .map_err(|e| TeeError::CollateralFetch {
                pccs_url: self.pccs_url.clone(),
                reason: format!("{e:#}"),
            })?;

        Ok(CachedCollateral::new(
            collateral,
            now_unix_us,
            CollateralSource::Pccs {
                url: self.pccs_url.clone(),
            },
        ))
    }

    /// Without the `pccs` feature the build carries no TLS stack, so the network
    /// path is unavailable. Every verification is then served from the local
    /// cache, or fails closed.
    #[cfg(not(feature = "pccs"))]
    pub async fn fetch_collateral(
        &self,
        _raw_quote: &[u8],
        _now_unix_us: u64,
    ) -> TeeResult<CachedCollateral> {
        Err(TeeError::CollateralFetch {
            pccs_url: self.pccs_url.clone(),
            reason: "this build was compiled without the `pccs` feature and therefore has no \
                     TLS stack; only the local collateral cache is available"
                .to_string(),
        })
    }

    /// Obtain collateral, preferring the PCCS and falling back to the local
    /// cache. Freshly fetched collateral is persisted best-effort.
    pub async fn acquire_collateral(&self, raw_quote: &[u8]) -> TeeResult<CollateralDecision> {
        let now_unix_us = crate::now_unix_us();

        let network = match self.fetch_collateral(raw_quote, now_unix_us).await {
            Ok(entry) => Ok(entry),
            Err(e) => Err(e.to_string()),
        };

        self.finish_acquire_collateral(network, now_unix_us).await
    }

    /// Resolve a live PCCS outcome against the optional local cache, offloading
    /// blocking cache I/O from Tokio worker threads.
    async fn finish_acquire_collateral(
        &self,
        network: Result<CachedCollateral, String>,
        now_unix_us: u64,
    ) -> TeeResult<CollateralDecision> {
        // Only scan the local cache when the live PCCS fetch failed; a
        // successful live fetch never consults the cached entry.
        let (cache, cache_read_error) = if network.is_err() {
            match &self.cache_dir {
                Some(dir) => {
                    let dir = dir.clone();
                    match tokio::task::spawn_blocking(move || collateral_cache::load_newest(&dir))
                        .await
                    {
                        Ok(Ok(entry)) => (entry, None),
                        Ok(Err(e)) => (None, Some(e.to_string())),
                        Err(e) => (None, Some(format!("cache read task failed: {e}"))),
                    }
                }
                None => (None, None),
            }
        } else {
            (None, None)
        };

        let mut decision = select_collateral_with_policy(
            network,
            cache,
            self.collateral_ttl,
            now_unix_us,
            self.collateral_policy,
        )
        .map_err(|e| match e {
            TeeError::NoCollateralAvailable { reason } => {
                let cache_status = match (&self.cache_dir, &cache_read_error) {
                    (None, _) => "cache_dir=<none>".to_string(),
                    (Some(dir), Some(err)) => {
                        format!("cache_dir={} unreadable: {err}", dir.display())
                    }
                    (Some(dir), None) => {
                        format!("cache_dir={} entry=absent", dir.display())
                    }
                };
                TeeError::NoCollateralAvailable {
                    reason: format!("{reason}; pccs_url={}; {cache_status}", self.pccs_url),
                }
            }
            other => other,
        })?;

        if decision.cached.source.is_pccs() {
            if let Some(dir) = &self.cache_dir {
                let cached = decision.cached.clone();
                let dir = dir.clone();
                match tokio::task::spawn_blocking(move || cached.save(&dir)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        decision.cache_write_error = Some(e.to_string());
                    }
                    Err(e) => {
                        decision.cache_write_error = Some(format!("cache write task failed: {e}"));
                    }
                }
            }
        }

        Ok(decision)
    }

    /// Verify a quote against collateral obtained from the PCCS or the cache.
    pub async fn verify_async(&self, raw_quote: &[u8]) -> TeeResult<QuoteVerification> {
        // Parse first: this rejects SGX quotes and malformed input with a
        // specific error, before any collateral is requested.
        let metadata: TdxQuoteMetadata = parse_tdx_quote(raw_quote)?;

        let decision = self.acquire_collateral(raw_quote).await?;

        let verified_at_unix_us = crate::now_unix_us();
        let now_secs = verified_at_unix_us / 1_000_000;

        // Real one-shot API: dcap_qvl::verify::verify(raw_quote, collateral, now_secs).
        let report = dcap_qvl::verify::verify(raw_quote, decision.collateral(), now_secs)
            .map_err(TeeError::verification_failed)?;

        let td = report.report.as_td10().ok_or(TeeError::NotATdxQuote {
            tee_type: metadata.tee_type,
        })?;
        let report_data = ReportData64::from(td.report_data);

        // The decoder used for the metadata and the verifier's own view of the
        // quote must agree; a divergence would mean verification and metadata
        // are talking about different bytes.
        if report_data != metadata.report_data {
            return Err(TeeError::internal(format!(
                "report_data divergence between the parsed quote ({}) and the verified report ({})",
                metadata.report_data.to_hex(),
                report_data.to_hex()
            )));
        }

        Ok(QuoteVerification {
            valid: true,
            report_data,
            tcb_status: report.status,
            advisory_ids: report.advisory_ids,
            qe_status: report.qe_status.status.to_string(),
            platform_status: report.platform_status.status.to_string(),
            quote_version: metadata.quote_version,
            report_kind: metadata.report_kind,
            collateral_source: decision.cached.source.clone(),
            collateral_age: decision.age,
            collateral_validity: decision.validity,
            degraded: decision.degraded,
            verified_at_unix_us,
        })
    }

    /// Verify a quote and additionally require that `report_data` is the value
    /// derived from `payload`.
    pub async fn verify_async_with_claim(
        &self,
        raw_quote: &[u8],
        payload: &[u8],
    ) -> TeeResult<QuoteVerification> {
        let verification = self.verify_async(raw_quote).await?;
        if !verification.report_data_matches(payload) {
            return Err(TeeError::ReportDataMismatch {
                expected: ReportData64::from(derive_report_data(payload)).to_hex(),
                observed: verification.report_data.to_hex(),
            });
        }
        Ok(verification)
    }

    /// Strict production verification: runs [`Self::verify_async`] and fails
    /// closed whenever the collateral decision was degraded (`degraded == true`)
    /// or expired (`CollateralValidity::StaleCache`).
    pub async fn verify_async_strict(&self, raw_quote: &[u8]) -> TeeResult<QuoteVerification> {
        let verification = self.verify_async(raw_quote).await?;
        enforce_strict_collateral(verification)
    }

    /// Strict production verification with `report_data` claim binding.
    pub async fn verify_async_strict_with_claim(
        &self,
        raw_quote: &[u8],
        payload: &[u8],
    ) -> TeeResult<QuoteVerification> {
        let verification = self.verify_async_strict(raw_quote).await?;
        if !verification.report_data_matches(payload) {
            return Err(TeeError::ReportDataMismatch {
                expected: ReportData64::from(derive_report_data(payload)).to_hex(),
                observed: verification.report_data.to_hex(),
            });
        }
        Ok(verification)
    }

    /// Verify a quote deterministically against caller-supplied collateral and
    /// an explicit timestamp `now_unix_us`, without performing network I/O or
    /// reading the system clock.
    ///
    /// Collateral provenance is respected: [`CollateralSource::Pccs`] is
    /// evaluated as a live fetch (`degraded = false`), while
    /// [`CollateralSource::LocalCache`] is evaluated through the cache fallback
    /// path (`degraded = true`, subject to `self.collateral_ttl` and
    /// `self.collateral_policy`).
    pub fn verify_with_collateral(
        &self,
        raw_quote: &[u8],
        collateral: CachedCollateral,
        now_unix_us: u64,
    ) -> TeeResult<QuoteVerification> {
        let metadata: TdxQuoteMetadata = parse_tdx_quote(raw_quote)?;
        let (network, cache) = if collateral.source.is_pccs() {
            (Ok(collateral), None)
        } else {
            (
                Err("offline caller-supplied local cache collateral".to_string()),
                Some(collateral),
            )
        };
        let decision = select_collateral_with_policy(
            network,
            cache,
            self.collateral_ttl,
            now_unix_us,
            self.collateral_policy,
        )?;
        let now_secs = now_unix_us / 1_000_000;
        let report = dcap_qvl::verify::verify(raw_quote, decision.collateral(), now_secs)
            .map_err(TeeError::verification_failed)?;
        let td = report.report.as_td10().ok_or(TeeError::NotATdxQuote {
            tee_type: metadata.tee_type,
        })?;
        let report_data = ReportData64::from(td.report_data);
        if report_data != metadata.report_data {
            return Err(TeeError::internal(format!(
                "report_data divergence between the parsed quote ({}) and the verified report ({})",
                metadata.report_data.to_hex(),
                report_data.to_hex()
            )));
        }
        Ok(QuoteVerification {
            valid: true,
            report_data,
            tcb_status: report.status,
            advisory_ids: report.advisory_ids,
            qe_status: report.qe_status.status.to_string(),
            platform_status: report.platform_status.status.to_string(),
            quote_version: metadata.quote_version,
            report_kind: metadata.report_kind,
            collateral_source: decision.cached.source.clone(),
            collateral_age: decision.age,
            collateral_validity: decision.validity,
            degraded: decision.degraded,
            verified_at_unix_us: now_unix_us,
        })
    }

    /// Strict deterministic verification against caller-supplied collateral:
    /// runs [`Self::verify_with_collateral`] and enforces
    /// [`enforce_strict_collateral`], failing closed on degraded or stale
    /// collateral.
    pub fn verify_strict_with_collateral(
        &self,
        raw_quote: &[u8],
        collateral: CachedCollateral,
        now_unix_us: u64,
    ) -> TeeResult<QuoteVerification> {
        let verification = self.verify_with_collateral(raw_quote, collateral, now_unix_us)?;
        enforce_strict_collateral(verification)
    }

    /// Synchronous [`Self::verify_async`], driven by a private current-thread
    /// Tokio runtime.
    ///
    /// Calling this from inside an existing async runtime returns
    /// [`TeeError::NestedRuntime`] rather than panicking.
    pub fn verify(&self, raw_quote: &[u8]) -> TeeResult<QuoteVerification> {
        self.block_on(self.verify_async(raw_quote))?
    }

    /// Synchronous [`Self::verify_async_with_claim`].
    pub fn verify_with_claim(
        &self,
        raw_quote: &[u8],
        payload: &[u8],
    ) -> TeeResult<QuoteVerification> {
        self.block_on(self.verify_async_with_claim(raw_quote, payload))?
    }

    /// Drive `future` on a fresh current-thread runtime.
    fn block_on<F: Future>(&self, future: F) -> TeeResult<F::Output> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(TeeError::NestedRuntime);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| TeeError::internal(format!("could not start a tokio runtime: {e}")))?;
        Ok(runtime.block_on(future))
    }
}

/// Enforces the strict production collateral policy on a [`QuoteVerification`],
/// failing closed whenever `degraded == true` or
/// `collateral_validity == CollateralValidity::StaleCache`.
pub fn enforce_strict_collateral(verification: QuoteVerification) -> TeeResult<QuoteVerification> {
    if verification.degraded || verification.collateral_validity == CollateralValidity::StaleCache {
        let validity = match verification.collateral_validity {
            CollateralValidity::Fresh => "fresh",
            CollateralValidity::LocalCache => "local-cache",
            CollateralValidity::StaleCache => "stale-cache",
        }
        .to_string();
        let reason = match (verification.degraded, verification.collateral_validity) {
            (true, CollateralValidity::StaleCache) => {
                "collateral was served from degraded stale cache"
            }
            (true, CollateralValidity::Fresh | CollateralValidity::LocalCache) => {
                "collateral was served from degraded local cache instead of live PCCS"
            }
            (false, CollateralValidity::StaleCache) => {
                "collateral exceeded configured TTL (StaleCache)"
            }
            (false, CollateralValidity::Fresh | CollateralValidity::LocalCache) => unreachable!(),
        };
        return Err(TeeError::StrictCollateralRejected {
            reason: reason.to_string(),
            degraded: verification.degraded,
            validity,
        });
    }
    Ok(verification)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcap_qvl::QuoteCollateralV3;
    use std::path::Path;

    fn collateral() -> QuoteCollateralV3 {
        QuoteCollateralV3 {
            pck_crl_issuer_chain: "issuer".into(),
            root_ca_crl: vec![1],
            pck_crl: vec![2],
            tcb_info_issuer_chain: "tcb-issuer".into(),
            tcb_info: "{}".into(),
            tcb_info_signature: vec![3],
            qe_identity_issuer_chain: "qe-issuer".into(),
            qe_identity: "{}".into(),
            qe_identity_signature: vec![4],
            pck_certificate_chain: None,
        }
    }

    fn pccs_entry(fetched_at: u64) -> CachedCollateral {
        CachedCollateral::new(
            collateral(),
            fetched_at,
            CollateralSource::Pccs {
                url: "https://pccs.example".into(),
            },
        )
    }

    fn cache_entry(fetched_at: u64) -> CachedCollateral {
        CachedCollateral::new(
            collateral(),
            fetched_at,
            CollateralSource::LocalCache {
                path: PathBuf::from("/tmp/collateral-x.json"),
            },
        )
    }

    const TTL: Duration = Duration::from_secs(3600);

    #[test]
    fn a_live_fetch_wins_and_is_not_degraded() {
        let now = 10_000_000_000u64;
        let decision =
            select_collateral(Ok(pccs_entry(now)), Some(cache_entry(now)), TTL, now).unwrap();

        assert_eq!(decision.validity, CollateralValidity::Fresh);
        assert!(!decision.degraded);
        assert!(decision.source().is_pccs());
        assert_eq!(decision.age, Duration::ZERO);
        assert!(decision.network_error.is_none());
    }

    #[test]
    fn a_failed_fetch_falls_back_to_a_fresh_cache_entry() {
        let now = 10_000_000_000u64;
        let fetched_at = now - 60_000_000; // one minute ago
        let decision = select_collateral(
            Err("connection refused".into()),
            Some(cache_entry(fetched_at)),
            TTL,
            now,
        )
        .unwrap();

        assert_eq!(decision.validity, CollateralValidity::LocalCache);
        assert!(
            decision.degraded,
            "cache fallback must be declared degraded"
        );
        assert!(!decision.source().is_pccs());
        assert_eq!(decision.age, Duration::from_secs(60));
        assert_eq!(
            decision.network_error.as_deref(),
            Some("connection refused")
        );
    }

    #[test]
    fn a_failed_fetch_with_stale_cache_fails_closed_by_default() {
        let now = 10_000_000_000u64;
        let fetched_at = now - (TTL.as_micros() as u64) - 1_000_000;
        match select_collateral(
            Err("timeout".into()),
            Some(cache_entry(fetched_at)),
            TTL,
            now,
        ) {
            Err(TeeError::StaleCollateralRejected {
                age_secs,
                ttl_secs,
                network_error,
            }) => {
                assert_eq!(age_secs, TTL.as_secs() + 1);
                assert_eq!(ttl_secs, TTL.as_secs());
                assert_eq!(network_error, "timeout");
            }
            other => panic!("expected StaleCollateralRejected, got {other:?}"),
        }
    }

    #[test]
    fn a_failed_fetch_falls_back_to_a_stale_cache_entry_when_explicitly_allowed() {
        let now = 10_000_000_000u64;
        let fetched_at = now - (TTL.as_micros() as u64) - 1;
        let decision = select_collateral_with_policy(
            Err("timeout".into()),
            Some(cache_entry(fetched_at)),
            TTL,
            now,
            CollateralPolicy::AllowStaleDegraded,
        )
        .unwrap();

        assert_eq!(decision.validity, CollateralValidity::StaleCache);
        assert!(decision.degraded);
        assert!(!decision.source().is_pccs());
    }

    #[test]
    fn no_fetch_and_no_cache_fails_closed() {
        let now = 10_000_000_000u64;
        match select_collateral(Err("offline".into()), None, TTL, now) {
            Err(TeeError::NoCollateralAvailable { reason }) => {
                assert!(reason.contains("offline"), "{reason}");
            }
            other => panic!("expected NoCollateralAvailable, got {other:?}"),
        }
    }

    #[test]
    fn provenance_classification_is_consistent_for_every_combination() {
        let now = 10_000_000_000u64;
        let cases: [(Result<CachedCollateral, String>, Option<CachedCollateral>); 3] = [
            (Ok(pccs_entry(now)), None),
            (Err("x".into()), Some(cache_entry(now))),
            (
                Err("x".into()),
                Some(cache_entry(now - TTL.as_micros() as u64 - 1)),
            ),
        ];
        // TEE-03: `Fresh` if and only if the source is a live PCCS fetch, and
        // `degraded` if and only if it is not.
        for (network, cache) in cases {
            let decision = select_collateral_with_policy(
                network,
                cache,
                TTL,
                now,
                CollateralPolicy::AllowStaleDegraded,
            )
            .unwrap();
            let from_pccs = decision.source().is_pccs();
            assert_eq!(decision.degraded, !from_pccs);
            assert_eq!(decision.validity == CollateralValidity::Fresh, from_pccs);
        }
    }

    #[test]
    fn verifier_configuration_is_inspectable() {
        let verifier = TdxVerifier::production();
        assert_eq!(verifier.pccs_url(), DEFAULT_PCCS_URL);
        assert!(verifier.cache_dir().is_none());
        assert_eq!(verifier.collateral_ttl(), DEFAULT_COLLATERAL_TTL);
        assert!(!verifier.is_offline_forced());

        let offline = verifier
            .clone()
            .with_cache_dir(Path::new("/tmp/x"))
            .with_collateral_ttl(Duration::from_secs(5))
            .with_network_timeout(Duration::ZERO);
        assert!(offline.is_offline_forced());
        assert_eq!(offline.collateral_ttl(), Duration::from_secs(5));
        assert_eq!(
            offline.cache_dir().map(|p| p.display().to_string()),
            Some("/tmp/x".into())
        );
    }

    #[test]
    fn a_garbage_quote_is_rejected_before_any_collateral_is_requested() {
        // The quote is decoded first, so malformed input fails as `QuoteParse`
        // without a PCCS request being made at all — the fail-closed ordering.
        let verifier = TdxVerifier::production();
        match verifier.verify(b"definitely not a quote") {
            Err(TeeError::QuoteParse { reason }) => assert!(!reason.is_empty()),
            other => panic!("expected QuoteParse, got {other:?}"),
        }
    }

    #[test]
    fn an_sgx_or_unparseable_quote_is_rejected_before_collateral_is_requested() {
        let verifier = TdxVerifier::production();
        match verifier.verify(&[0u8; 16]) {
            Err(TeeError::QuoteParse { .. }) => {}
            other => panic!("expected QuoteParse, got {other:?}"),
        }
    }

    #[cfg(feature = "pccs")]
    #[test]
    fn the_default_pccs_url_is_dcap_qvls_own_constant() {
        assert_eq!(DEFAULT_PCCS_URL, dcap_qvl::PHALA_PCCS_URL);
        assert_eq!(DEFAULT_PCCS_URL, "https://pccs.phala.network");
    }

    #[cfg(not(feature = "pccs"))]
    #[test]
    fn without_the_pccs_feature_the_network_path_fails_closed() {
        let verifier = TdxVerifier::production();
        let inner = verifier
            .block_on(verifier.fetch_collateral(&[0u8; 16], 0))
            .expect("the private runtime starts");

        match inner {
            Err(TeeError::CollateralFetch { reason, .. }) => {
                assert!(reason.contains("pccs"), "{reason}");
            }
            other => panic!("expected CollateralFetch, got {other:?}"),
        }
        assert_eq!(DEFAULT_PCCS_URL, "https://pccs.phala.network");
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let mut path = std::env::temp_dir();
            path.push(format!(
                "arkhe-tee-verifier-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Scratch(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn current_thread_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime")
    }

    #[test]
    fn live_fetch_persists_to_cache_and_immediate_offline_fallback_reads_it() {
        let scratch = Scratch::new("live-persist");
        // Seed a corrupt file alongside; a live fetch must not scan the cache
        // and must still persist the fresh entry cleanly.
        std::fs::write(scratch.path().join("collateral-corrupt.json"), "{ bad json").unwrap();

        let verifier = TdxVerifier::new(
            "http://127.0.0.1:1",
            Some(scratch.path().to_path_buf()),
            TTL,
            Duration::ZERO,
        );
        let now = crate::now_unix_us();
        let live = pccs_entry(now);

        current_thread_rt().block_on(async {
            let decision = verifier
                .finish_acquire_collateral(Ok(live.clone()), now)
                .await
                .expect("live fetch decision");
            assert!(!decision.degraded);
            assert_eq!(decision.validity, CollateralValidity::Fresh);
            assert!(decision.source().is_pccs());
            assert!(decision.network_error.is_none());
            assert!(decision.cache_write_error.is_none());

            // Because the blocking write was awaited before returning, an
            // immediate offline fallback sees the persisted entry.
            let fallback = verifier
                .acquire_collateral(&[0u8; 16])
                .await
                .expect("offline fallback reads persisted entry");
            assert!(fallback.degraded);
            assert_eq!(fallback.validity, CollateralValidity::LocalCache);
            assert!(!fallback.source().is_pccs());
            assert_eq!(fallback.cached.fetched_at_unix_us, now);
            assert!(fallback.network_error.is_some());
        });
    }

    #[test]
    fn live_fetch_records_cache_write_error_without_failing_verification() {
        let scratch = Scratch::new("write-err");
        // Point cache_dir at a regular file so `create_dir_all` fails.
        let blocking_file = scratch.path().join("not-a-directory");
        std::fs::write(&blocking_file, b"file").unwrap();

        let verifier = TdxVerifier::new(
            "http://127.0.0.1:1",
            Some(blocking_file),
            TTL,
            Duration::ZERO,
        );
        let now = crate::now_unix_us();

        current_thread_rt().block_on(async {
            let decision = verifier
                .finish_acquire_collateral(Ok(pccs_entry(now)), now)
                .await
                .expect("cache write failure must not fail verification");
            assert!(!decision.degraded);
            assert_eq!(decision.validity, CollateralValidity::Fresh);
            assert!(decision.source().is_pccs());
            assert!(
                decision.cache_write_error.is_some(),
                "expected cache_write_error to be recorded"
            );
        });
    }

    #[test]
    fn offline_fallback_reports_absent_corrupt_and_missing_cache_statuses() {
        let now = crate::now_unix_us();

        current_thread_rt().block_on(async {
            // 1. No cache_dir configured.
            let no_cache = TdxVerifier::new("http://127.0.0.1:1", None, TTL, Duration::ZERO);
            match no_cache
                .finish_acquire_collateral(Err("offline".into()), now)
                .await
            {
                Err(TeeError::NoCollateralAvailable { reason }) => {
                    assert!(reason.contains("cache_dir=<none>"), "{reason}");
                    assert!(reason.contains("offline"), "{reason}");
                }
                other => panic!("expected NoCollateralAvailable, got {other:?}"),
            }

            // 2. Empty cache_dir.
            let empty_dir = Scratch::new("empty");
            let empty_verifier = TdxVerifier::new(
                "http://127.0.0.1:1",
                Some(empty_dir.path().to_path_buf()),
                TTL,
                Duration::ZERO,
            );
            match empty_verifier
                .finish_acquire_collateral(Err("offline".into()), now)
                .await
            {
                Err(TeeError::NoCollateralAvailable { reason }) => {
                    assert!(reason.contains("entry=absent"), "{reason}");
                }
                other => panic!("expected NoCollateralAvailable, got {other:?}"),
            }

            // 3. Corrupt cache_dir.
            let corrupt_dir = Scratch::new("corrupt");
            std::fs::write(corrupt_dir.path().join("collateral-broken.json"), "{").unwrap();
            let corrupt_verifier = TdxVerifier::new(
                "http://127.0.0.1:1",
                Some(corrupt_dir.path().to_path_buf()),
                TTL,
                Duration::ZERO,
            );
            match corrupt_verifier
                .finish_acquire_collateral(Err("offline".into()), now)
                .await
            {
                Err(TeeError::NoCollateralAvailable { reason }) => {
                    assert!(reason.contains("unreadable:"), "{reason}");
                }
                other => panic!("expected NoCollateralAvailable, got {other:?}"),
            }

            // 4. Stale cache entry is rejected fail-closed by default...
            let stale_dir = Scratch::new("stale");
            let stale_entry = pccs_entry(now.saturating_sub(TTL.as_micros() as u64 + 1_000_000));
            stale_entry.save(stale_dir.path()).unwrap();
            let stale_verifier = TdxVerifier::new(
                "http://127.0.0.1:1",
                Some(stale_dir.path().to_path_buf()),
                TTL,
                Duration::ZERO,
            );
            assert_eq!(
                stale_verifier.collateral_policy(),
                CollateralPolicy::FailClosedOnStale
            );
            match stale_verifier
                .finish_acquire_collateral(Err("offline".into()), now)
                .await
            {
                Err(TeeError::StaleCollateralRejected {
                    age_secs,
                    ttl_secs,
                    network_error,
                }) => {
                    assert!(age_secs > ttl_secs);
                    assert_eq!(ttl_secs, TTL.as_secs());
                    assert_eq!(network_error, "offline");
                }
                other => panic!("expected StaleCollateralRejected, got {other:?}"),
            }

            // ...and succeeds as degraded StaleCache only when explicitly opted in.
            let permissive_verifier =
                stale_verifier.with_collateral_policy(CollateralPolicy::AllowStaleDegraded);
            assert_eq!(
                permissive_verifier.collateral_policy(),
                CollateralPolicy::AllowStaleDegraded
            );
            let decision = permissive_verifier
                .finish_acquire_collateral(Err("offline".into()), now)
                .await
                .expect("explicit AllowStaleDegraded fallback succeeds");
            assert!(decision.degraded);
            assert_eq!(decision.validity, CollateralValidity::StaleCache);
            assert!(!decision.source().is_pccs());
        });
    }

    #[cfg(feature = "pccs")]
    #[test]
    fn clones_share_one_lazily_initialized_http_client() {
        let verifier = TdxVerifier::new("http://127.0.0.1:1", None, TTL, Duration::from_secs(5));
        let clone = verifier.clone();

        assert!(Arc::ptr_eq(&verifier.http_client, &clone.http_client));
        assert!(
            verifier.http_client.lock().unwrap().is_none(),
            "client must be initialized lazily"
        );
        let debug_before = format!("{verifier:?}");
        assert!(debug_before.contains("TdxVerifier"), "{debug_before}");
        assert!(
            debug_before.contains("http_client_initialized: false"),
            "{debug_before}"
        );

        let _client = verifier.http_client().expect("builds pooled client");

        assert!(
            verifier.http_client.lock().unwrap().is_some(),
            "verifier should store initialized client"
        );
        assert!(
            clone.http_client.lock().unwrap().is_some(),
            "clone must observe the same initialized client"
        );
        let debug_after = format!("{clone:?}");
        assert!(
            debug_after.contains("http_client_initialized: true"),
            "{debug_after}"
        );
    }

    #[cfg(feature = "pccs")]
    #[test]
    fn offline_mode_avoids_initializing_http_client() {
        let verifier = TdxVerifier::new("http://127.0.0.1:1", None, TTL, Duration::ZERO);
        assert!(verifier.is_offline_forced());

        current_thread_rt().block_on(async {
            match verifier.fetch_collateral(&[0u8; 16], 0).await {
                Err(TeeError::CollateralFetch { pccs_url, reason }) => {
                    assert_eq!(pccs_url, "http://127.0.0.1:1");
                    assert!(reason.contains("timed out"), "{reason}");
                }
                other => panic!("expected CollateralFetch, got {other:?}"),
            }
        });

        assert!(
            verifier.http_client.lock().unwrap().is_none(),
            "offline fetch must not initialize CollateralClient"
        );
    }

    #[test]
    fn enforce_strict_collateral_accepts_live_fresh_and_rejects_degraded_or_stale() {
        let base = QuoteVerification {
            valid: true,
            report_data: ReportData64::from([0u8; 64]),
            tcb_status: "UpToDate".into(),
            advisory_ids: vec![],
            qe_status: "UpToDate".into(),
            platform_status: "UpToDate".into(),
            quote_version: 4,
            report_kind: TdReportKind::Td10,
            collateral_source: CollateralSource::Pccs {
                url: DEFAULT_PCCS_URL.into(),
            },
            collateral_age: Duration::from_secs(10),
            collateral_validity: CollateralValidity::Fresh,
            degraded: false,
            verified_at_unix_us: 1_700_000_000_000_000,
        };

        assert!(enforce_strict_collateral(base.clone()).is_ok());

        let mut degraded_fresh = base.clone();
        degraded_fresh.degraded = true;
        match enforce_strict_collateral(degraded_fresh) {
            Err(TeeError::StrictCollateralRejected {
                degraded: true,
                validity,
                ..
            }) => assert_eq!(validity, "fresh"),
            other => panic!("expected StrictCollateralRejected for degraded fresh, got {other:?}"),
        }

        let mut live_stale = base.clone();
        live_stale.collateral_validity = CollateralValidity::StaleCache;
        match enforce_strict_collateral(live_stale) {
            Err(TeeError::StrictCollateralRejected {
                degraded: false,
                validity,
                ..
            }) => assert_eq!(validity, "stale-cache"),
            other => panic!("expected StrictCollateralRejected for stale, got {other:?}"),
        }

        let mut degraded_stale = base;
        degraded_stale.degraded = true;
        degraded_stale.collateral_validity = CollateralValidity::StaleCache;
        match enforce_strict_collateral(degraded_stale) {
            Err(TeeError::StrictCollateralRejected {
                degraded: true,
                validity,
                ..
            }) => assert_eq!(validity, "stale-cache"),
            other => panic!("expected StrictCollateralRejected for degraded stale, got {other:?}"),
        }
    }
}
