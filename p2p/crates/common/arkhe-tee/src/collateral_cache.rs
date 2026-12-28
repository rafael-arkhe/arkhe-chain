//! On-disk cache of PCCS collateral, with an explicit TTL and provenance.
//!
//! The cache exists so that a verifier can still reach a decision when the PCCS
//! is unreachable. Because "verified against collateral fetched from a remote
//! service" and "verified against collateral pulled off local disk" are very
//! different claims, every cache entry records where it came from, and the
//! loading functions rewrite the recorded source to
//! [`CollateralSource::LocalCache`]. A cached entry can therefore never be
//! reported as a live PCCS fetch (invariant `TEE-03`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use dcap_qvl::QuoteCollateralV3;
use serde::{Deserialize, Serialize};

use crate::error::{TeeError, TeeResult};

/// Default collateral time-to-live: 24 hours.
///
/// Intel's collateral carries its own `nextUpdate` deadline inside the signed
/// `tcb_info`; this TTL is a local freshness bound layered on top, not a
/// replacement for that check.
pub const DEFAULT_COLLATERAL_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Limite máximo em bytes permitido ao ler arquivos do cache de colateral
/// (`collateral-*.json` e `cache-index.json`), prevenindo alocação ilimitada.
pub const MAX_COLLATERAL_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Comprimento máximo em bytes aceito por [`validate_cache_key`].
const MAX_CACHE_KEY_LEN: usize = 64;

/// Comprimento hexadecimal canônico de um Intel FMSPC (6 bytes = 12 dígitos hex).
const FMSPC_HEX_LEN: usize = 12;

/// Contador monotônico para nomes únicos de arquivos temporários em [`write_atomic`].
static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Valida uma chave de cache de colateral (`[a-z0-9-]`, de 1 a 64 bytes).
///
/// Rejeita separadores de diretório, `..`, maiúsculas, espaços e chaves vazias
/// ou acima de 64 bytes com [`TeeError::CacheCorrupt`].
pub fn validate_cache_key(key: &str) -> TeeResult<()> {
    if key.is_empty() || key.len() > MAX_CACHE_KEY_LEN {
        return Err(TeeError::CacheCorrupt {
            path: PathBuf::from(key),
            reason: format!(
                "invalid cache key length: expected 1..={MAX_CACHE_KEY_LEN} bytes, got {}",
                key.len()
            ),
        });
    }
    if !key
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(TeeError::CacheCorrupt {
            path: PathBuf::from(key),
            reason: "invalid cache key: only [a-z0-9-] characters are allowed".into(),
        });
    }
    Ok(())
}

/// File-name prefix for cache entries.
const CACHE_FILE_PREFIX: &str = "collateral-";

/// File-name suffix for cache entries.
const CACHE_FILE_SUFFIX: &str = ".json";

/// Metadata index mapping cache filenames to file stamps and fetch timestamps.
/// Ignored by [`list_cache_files`] because it does not start with `collateral-`.
const CACHE_INDEX_FILE: &str = "cache-index.json";

/// Lightweight filesystem fingerprint used to invalidate stale index entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileStamp {
    len: u64,
    modified_secs: u64,
    modified_nanos: u32,
}

/// One indexed collateral cache file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheIndexEntry {
    len: u64,
    modified_secs: u64,
    modified_nanos: u32,
    fetched_at_unix_us: u64,
}

impl CacheIndexEntry {
    fn from_stamp(stamp: FileStamp, fetched_at_unix_us: u64) -> Self {
        Self {
            len: stamp.len,
            modified_secs: stamp.modified_secs,
            modified_nanos: stamp.modified_nanos,
            fetched_at_unix_us,
        }
    }

    fn stamp(&self) -> FileStamp {
        FileStamp {
            len: self.len,
            modified_secs: self.modified_secs,
            modified_nanos: self.modified_nanos,
        }
    }
}

/// On-disk index for fast `load_newest` scans without deserializing every file.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheIndex {
    entries: BTreeMap<String, CacheIndexEntry>,
}

/// Minimal header parsed for unindexed cache files to extract `fetched_at_unix_us`
/// without deserializing the full `QuoteCollateralV3` payload.
#[derive(Deserialize)]
struct CollateralTimestampHeader {
    fetched_at_unix_us: u64,
}

/// Internal counters for verifying `load_newest` index behavior in tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct LoadNewestStats {
    index_hits: usize,
    header_reads: usize,
    full_loads: usize,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(FileStamp {
        len: meta.len(),
        modified_secs: modified.as_secs(),
        modified_nanos: modified.subsec_nanos(),
    })
}

fn read_bounded_to_string(path: &Path, max_bytes: usize) -> TeeResult<String> {
    let file = File::open(path).map_err(|e| TeeError::CacheIo {
        path: path.to_path_buf(),
        source: e,
    })?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| TeeError::CacheIo {
            path: path.to_path_buf(),
            source: e,
        })?;
    if buf.len() > max_bytes {
        return Err(TeeError::CacheCorrupt {
            path: path.to_path_buf(),
            reason: format!("cache file exceeds maximum allowed size of {max_bytes} bytes"),
        });
    }
    String::from_utf8(buf).map_err(|e| TeeError::CacheCorrupt {
        path: path.to_path_buf(),
        reason: format!("cache file is not valid UTF-8: {e}"),
    })
}

#[cfg(test)]
thread_local! {
    static SYNCED_PARENT_DIRS: std::cell::RefCell<Vec<(PathBuf, Vec<String>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn take_synced_parent_dirs() -> Vec<(PathBuf, Vec<String>)> {
    SYNCED_PARENT_DIRS.with(|dirs| std::mem::take(&mut *dirs.borrow_mut()))
}

#[cfg(all(test, unix))]
fn record_parent_dir_sync(parent: &Path) {
    let mut entries = std::fs::read_dir(parent)
        .ok()
        .map(|iter| {
            iter.filter_map(|entry| {
                entry
                    .ok()
                    .and_then(|e| e.file_name().to_str().map(str::to_owned))
            })
            .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    entries.sort();
    SYNCED_PARENT_DIRS.with(|dirs| dirs.borrow_mut().push((parent.to_path_buf(), entries)));
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> TeeResult<()> {
    let dir = File::open(parent).map_err(|e| TeeError::CacheIo {
        path: parent.to_path_buf(),
        source: e,
    })?;
    dir.sync_all().map_err(|e| TeeError::CacheIo {
        path: parent.to_path_buf(),
        source: e,
    })?;
    #[cfg(test)]
    record_parent_dir_sync(parent);
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> TeeResult<()> {
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> TeeResult<()> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| TeeError::CacheIo {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cache path has no valid file name",
            ),
        })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let counter = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("{file_name}.tmp.{}.{counter}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| TeeError::CacheIo {
            path: path.to_path_buf(),
            source: e,
        })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(TeeError::CacheIo {
            path: path.to_path_buf(),
            source: e,
        });
    }
    drop(file);

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(TeeError::CacheIo {
            path: path.to_path_buf(),
            source: e,
        });
    }

    sync_parent_dir(parent)?;

    Ok(())
}

fn load_index(dir: &Path) -> CacheIndex {
    let path = dir.join(CACHE_INDEX_FILE);
    let Ok(raw) = read_bounded_to_string(&path, MAX_COLLATERAL_FILE_BYTES) else {
        return CacheIndex::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Persist the metadata index best-effort; errors (e.g. read-only cache
/// directories) are ignored so reads and saves remain functional.
fn save_index(dir: &Path, index: &CacheIndex) {
    let Ok(json) = serde_json::to_string(index) else {
        return;
    };
    let _ = write_atomic(&dir.join(CACHE_INDEX_FILE), json.as_bytes());
}

fn read_fetched_at_header(path: &Path) -> TeeResult<u64> {
    let raw = read_bounded_to_string(path, MAX_COLLATERAL_FILE_BYTES)?;
    let header: CollateralTimestampHeader =
        serde_json::from_str(&raw).map_err(|e| TeeError::CacheCorrupt {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;
    Ok(header.fetched_at_unix_us)
}

/// Where a collateral set came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollateralSource {
    /// Fetched live from a PCCS during this process.
    Pccs {
        /// Base URL that served the collateral.
        url: String,
    },
    /// Read back from a local cache file.
    LocalCache {
        /// Path of the cache file.
        path: PathBuf,
    },
}

impl CollateralSource {
    /// True only for a live PCCS fetch.
    pub fn is_pccs(&self) -> bool {
        matches!(self, CollateralSource::Pccs { .. })
    }

    /// Short human-readable description used in logs and evidence reports.
    pub fn describe(&self) -> String {
        match self {
            CollateralSource::Pccs { url } => format!("pccs:{url}"),
            CollateralSource::LocalCache { path } => format!("local-cache:{}", path.display()),
        }
    }
}

/// Freshness of a collateral set with respect to a TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollateralValidity {
    /// Fetched from the network and within its TTL.
    Fresh,
    /// Read from the local cache and within its TTL.
    LocalCache,
    /// Past its TTL. Usable only in degraded mode, and never silently treated
    /// as fresh.
    StaleCache,
}

/// A collateral set together with its fetch timestamp and provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedCollateral {
    /// The DCAP collateral itself.
    pub collateral: QuoteCollateralV3,
    /// When the collateral was obtained, in microseconds since the Unix epoch.
    pub fetched_at_unix_us: u64,
    /// Where the collateral was obtained from.
    pub source: CollateralSource,
}

impl CachedCollateral {
    /// Wrap a freshly obtained collateral set.
    pub fn new(
        collateral: QuoteCollateralV3,
        fetched_at_unix_us: u64,
        source: CollateralSource,
    ) -> Self {
        Self {
            collateral,
            fetched_at_unix_us,
            source,
        }
    }

    /// Age relative to an explicit `now`, saturating at zero for timestamps in
    /// the future.
    pub fn age_at(&self, now_unix_us: u64) -> Duration {
        Duration::from_micros(now_unix_us.saturating_sub(self.fetched_at_unix_us))
    }

    /// Age relative to the system clock.
    pub fn age(&self) -> Duration {
        self.age_at(crate::now_unix_us())
    }

    /// True when the entry is strictly older than `ttl`.
    ///
    /// The boundary is exclusive: an entry whose age is exactly `ttl` is *not*
    /// stale.
    pub fn is_stale(&self, ttl: Duration, now_unix_us: u64) -> bool {
        self.age_at(now_unix_us) > ttl
    }

    /// [`Self::is_stale`] against the system clock.
    pub fn is_stale_now(&self, ttl: Duration) -> bool {
        self.is_stale(ttl, crate::now_unix_us())
    }

    /// Classify this entry against `ttl`.
    pub fn validity(&self, ttl: Duration, now_unix_us: u64) -> CollateralValidity {
        if self.is_stale(ttl, now_unix_us) {
            CollateralValidity::StaleCache
        } else if self.source.is_pccs() {
            CollateralValidity::Fresh
        } else {
            CollateralValidity::LocalCache
        }
    }

    /// True when the collateral did not come from a live PCCS fetch.
    pub fn is_degraded(&self) -> bool {
        !self.source.is_pccs()
    }

    /// Timestamp rendered as RFC 3339, when representable.
    pub fn fetched_at_rfc3339(&self) -> Option<String> {
        crate::unix_us_to_rfc3339(self.fetched_at_unix_us)
    }

    /// The FMSPC encoded in the signed `tcb_info`, when it parses.
    ///
    /// `dcap_qvl::tcb_info::TcbInfo` is `camelCase` and requires all of
    /// `id`/`version`/`issueDate`/`nextUpdate`/`fmspc`/`pceId`/`tcbType`/
    /// `tcbEvaluationDataNumber`/`tcbLevels`; anything else falls back to the
    /// hash-based key.
    pub fn fmspc(&self) -> Option<String> {
        let parsed: dcap_qvl::tcb_info::TcbInfo =
            serde_json::from_str(&self.collateral.tcb_info).ok()?;
        Some(parsed.fmspc)
    }

    /// File-name stem used for this entry's cache file.
    ///
    /// Prefers a validated 12-hex-character FMSPC, which is stable across
    /// reboots of the same platform; falls back to a truncated BLAKE3 of the
    /// `tcb_info` string when the signed blob cannot be parsed or carries a
    /// non-canonical FMSPC.
    pub fn cache_key(&self) -> String {
        if let Some(fmspc) = self.fmspc() {
            let trimmed = fmspc.trim();
            if trimmed.len() == FMSPC_HEX_LEN && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                let candidate = format!("fmspc-{}", trimmed.to_ascii_lowercase());
                if validate_cache_key(&candidate).is_ok() {
                    return candidate;
                }
            }
        }
        let digest = blake3::hash(self.collateral.tcb_info.as_bytes()).to_hex();
        format!("tcbinfo-{}", &digest[..16])
    }

    /// Path this entry occupies inside `dir`.
    pub fn cache_path(&self, dir: &Path) -> PathBuf {
        dir.join(format!(
            "{CACHE_FILE_PREFIX}{}{CACHE_FILE_SUFFIX}",
            self.cache_key()
        ))
    }

    /// Write the entry into `dir`, creating the directory when needed, and
    /// return the path written.
    ///
    /// Uses an atomic write (`<file>.tmp.<pid>.<counter>` + `sync_all` +
    /// `rename` + `sync_parent_dir`) so concurrent readers never observe a
    /// partially written file and committed entries remain recoverable after
    /// power loss on Unix filesystems.
    pub fn save(&self, dir: &Path) -> TeeResult<PathBuf> {
        std::fs::create_dir_all(dir).map_err(|e| TeeError::CacheIo {
            path: dir.to_path_buf(),
            source: e,
        })?;

        let path = self.cache_path(dir);
        let json = serde_json::to_string_pretty(self)?;
        write_atomic(&path, json.as_bytes())?;

        if let (Some(name), Some(stamp)) =
            (path.file_name().and_then(|n| n.to_str()), file_stamp(&path))
        {
            let mut index = load_index(dir);
            index.entries.insert(
                name.to_string(),
                CacheIndexEntry::from_stamp(stamp, self.fetched_at_unix_us),
            );
            save_index(dir, &index);
        }

        Ok(path)
    }
}

/// Cache-file paths present in `dir`, sorted for deterministic iteration.
///
/// A missing directory yields an empty list; it is not an error.
pub fn list_cache_files(dir: &Path) -> TeeResult<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(TeeError::CacheIo {
                path: dir.to_path_buf(),
                source: e,
            })
        }
    };

    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| TeeError::CacheIo {
            path: dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };
        if name.starts_with(CACHE_FILE_PREFIX) && name.ends_with(CACHE_FILE_SUFFIX) {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

/// Read one cache file and stamp it as [`CollateralSource::LocalCache`].
fn load_file(path: &Path) -> TeeResult<CachedCollateral> {
    let raw = read_bounded_to_string(path, MAX_COLLATERAL_FILE_BYTES)?;

    let mut entry: CachedCollateral =
        serde_json::from_str(&raw).map_err(|e| TeeError::CacheCorrupt {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;

    // Provenance is rewritten on read: a file on local disk is never evidence of
    // a live PCCS fetch, whatever the file itself claims.
    entry.source = CollateralSource::LocalCache {
        path: path.to_path_buf(),
    };
    Ok(entry)
}

/// Load the entry stored under an explicit `key`, or `None` when absent.
pub fn load_by_key(dir: &Path, key: &str) -> TeeResult<Option<CachedCollateral>> {
    validate_cache_key(key)?;
    let path = dir.join(format!("{CACHE_FILE_PREFIX}{key}{CACHE_FILE_SUFFIX}"));
    if !path.exists() {
        return Ok(None);
    }
    load_file(&path).map(Some)
}

/// Load the most recently fetched entry in `dir`, or `None` when the directory
/// holds no usable entry.
///
/// Uses `cache-index.json` when file length and modification time match, parses
/// only a minimal timestamp header for unindexed files, and performs a full
/// `load_file` parse only on the highest-timestamp candidate (falling back down
/// the sorted list if corrupt). If every entry present is corrupt, the last
/// failure is returned as [`TeeError::CacheCorrupt`].
pub fn load_newest(dir: &Path) -> TeeResult<Option<CachedCollateral>> {
    load_newest_with_stats(dir).map(|(entry, _)| entry)
}

fn load_newest_with_stats(dir: &Path) -> TeeResult<(Option<CachedCollateral>, LoadNewestStats)> {
    let files = list_cache_files(dir)?;
    let mut stats = LoadNewestStats::default();
    if files.is_empty() {
        return Ok((None, stats));
    }

    let mut index = load_index(dir);
    let mut index_dirty = false;
    let mut present_names = HashSet::with_capacity(files.len());
    let mut candidates: Vec<(u64, String, PathBuf)> = Vec::with_capacity(files.len());
    let mut last_error: Option<TeeError> = None;

    for path in files {
        let Some(name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        present_names.insert(name.clone());

        let stamp = file_stamp(&path);
        if let (Some(stamp), Some(indexed)) = (stamp, index.entries.get(&name)) {
            if indexed.stamp() == stamp {
                stats.index_hits += 1;
                candidates.push((indexed.fetched_at_unix_us, name, path));
                continue;
            }
        }

        stats.header_reads += 1;
        match read_fetched_at_header(&path) {
            Ok(fetched_at_unix_us) => {
                if let Some(stamp) = stamp {
                    index.entries.insert(
                        name.clone(),
                        CacheIndexEntry::from_stamp(stamp, fetched_at_unix_us),
                    );
                    index_dirty = true;
                }
                candidates.push((fetched_at_unix_us, name, path));
            }
            Err(e) => {
                if index.entries.remove(&name).is_some() {
                    index_dirty = true;
                }
                last_error = Some(e);
            }
        }
    }

    let before_prune = index.entries.len();
    index.entries.retain(|name, _| present_names.contains(name));
    if index.entries.len() != before_prune {
        index_dirty = true;
    }

    // Sort newest first; break ties by ascending path to match list_cache_files order.
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(&b.2)));

    let mut newest: Option<CachedCollateral> = None;
    for (_, name, path) in candidates {
        stats.full_loads += 1;
        match load_file(&path) {
            Ok(entry) => {
                newest = Some(entry);
                break;
            }
            Err(e) => {
                if index.entries.remove(&name).is_some() {
                    index_dirty = true;
                }
                last_error = Some(e);
            }
        }
    }

    if index_dirty {
        save_index(dir, &index);
    }

    match (newest, last_error) {
        (Some(entry), _) => Ok((Some(entry), stats)),
        (None, Some(e)) => Err(e),
        (None, None) => Ok((None, stats)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// Test scratch directory removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "arkhe-tee-cache-{tag}-{}-{}",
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

    /// A structurally complete `QuoteCollateralV3` with the given `tcb_info`.
    fn collateral_with_tcb_info(tcb_info: &str) -> QuoteCollateralV3 {
        QuoteCollateralV3 {
            pck_crl_issuer_chain: "issuer".into(),
            root_ca_crl: vec![1, 2, 3],
            pck_crl: vec![4, 5, 6],
            tcb_info_issuer_chain: "tcb-issuer".into(),
            tcb_info: tcb_info.to_string(),
            tcb_info_signature: vec![7, 8, 9],
            qe_identity_issuer_chain: "qe-issuer".into(),
            qe_identity: "{}".into(),
            qe_identity_signature: vec![10, 11, 12],
            pck_certificate_chain: Some("chain".into()),
        }
    }

    const TCB_INFO_WITH_FMSPC: &str = r#"{
        "id": "TDX",
        "version": 3,
        "issueDate": "2024-01-01T00:00:00Z",
        "nextUpdate": "2030-01-01T00:00:00Z",
        "fmspc": "00906EA10000",
        "pceId": "0000",
        "tcbType": 0,
        "tcbEvaluationDataNumber": 17,
        "tcbLevels": []
    }"#;

    fn pccs(url: &str) -> CollateralSource {
        CollateralSource::Pccs { url: url.into() }
    }

    #[test]
    fn ttl_boundary_is_exclusive() {
        let ttl = Duration::from_secs(3600);
        let now = 10_000_000_000u64;

        let exactly_at_ttl = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            now - ttl.as_micros() as u64,
            pccs("https://pccs.example"),
        );
        assert_eq!(exactly_at_ttl.age_at(now), ttl);
        assert!(!exactly_at_ttl.is_stale(ttl, now));
        assert_eq!(exactly_at_ttl.validity(ttl, now), CollateralValidity::Fresh);

        let one_microsecond_past = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            now - ttl.as_micros() as u64 - 1,
            pccs("https://pccs.example"),
        );
        assert!(one_microsecond_past.is_stale(ttl, now));
        assert_eq!(
            one_microsecond_past.validity(ttl, now),
            CollateralValidity::StaleCache
        );
    }

    #[test]
    fn future_timestamps_saturate_to_zero_age() {
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            5_000_000,
            pccs("https://pccs.example"),
        );
        assert_eq!(entry.age_at(1_000_000), Duration::ZERO);
        assert!(!entry.is_stale(Duration::from_secs(1), 1_000_000));
    }

    #[test]
    fn validity_distinguishes_network_from_local_cache() {
        let ttl = Duration::from_secs(3600);
        let now = 10_000_000_000u64;

        let fresh = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            now,
            pccs("https://pccs.example"),
        );
        assert_eq!(fresh.validity(ttl, now), CollateralValidity::Fresh);
        assert!(!fresh.is_degraded());

        let cached = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            now,
            CollateralSource::LocalCache {
                path: PathBuf::from("/tmp/x.json"),
            },
        );
        assert_eq!(cached.validity(ttl, now), CollateralValidity::LocalCache);
        assert!(cached.is_degraded());

        let stale = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            now - ttl.as_micros() as u64 - 5,
            pccs("https://pccs.example"),
        );
        assert_eq!(stale.validity(ttl, now), CollateralValidity::StaleCache);
    }

    #[test]
    fn json_round_trip_preserves_collateral_bytes() {
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            1_700_000_000_123_456,
            pccs("https://pccs.phala.network"),
        );

        let json = serde_json::to_string_pretty(&entry).unwrap();
        let back: CachedCollateral = serde_json::from_str(&json).unwrap();
        assert_eq!(back, entry);
        assert_eq!(back.collateral.root_ca_crl, vec![1, 2, 3]);
        assert_eq!(back.collateral.pck_crl, vec![4, 5, 6]);
        assert_eq!(
            back.collateral.pck_certificate_chain.as_deref(),
            Some("chain")
        );
        assert_eq!(back.fetched_at_unix_us, 1_700_000_000_123_456);
    }

    #[test]
    fn save_then_load_marks_the_provenance_as_local_cache() {
        let scratch = Scratch::new("roundtrip");
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            1_700_000_000_000_000,
            pccs("https://pccs.phala.network"),
        );

        let path = entry.save(scratch.path()).unwrap();
        assert!(path.exists());
        assert!(path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .contains("00906ea10000"));

        let loaded = load_newest(scratch.path()).unwrap().expect("entry present");
        assert_eq!(loaded.collateral, entry.collateral);
        assert_eq!(loaded.fetched_at_unix_us, entry.fetched_at_unix_us);
        assert!(
            loaded.is_degraded(),
            "loaded entries are never PCCS-sourced"
        );
        match &loaded.source {
            CollateralSource::LocalCache { path: p } => assert_eq!(p, &path),
            other => panic!("expected LocalCache provenance, got {other:?}"),
        }

        let by_key = load_by_key(scratch.path(), &entry.cache_key())
            .unwrap()
            .expect("entry present by key");
        assert_eq!(by_key.fetched_at_unix_us, entry.fetched_at_unix_us);
    }

    #[test]
    fn absent_collateral_is_not_an_error() {
        let scratch = Scratch::new("absent");
        assert!(load_newest(scratch.path()).unwrap().is_none());
        assert!(load_by_key(scratch.path(), "fmspc-00906ea10000")
            .unwrap()
            .is_none());

        // A directory that does not exist at all behaves the same way.
        let missing = scratch.path().join("nope");
        assert!(load_newest(&missing).unwrap().is_none());
        assert!(list_cache_files(&missing).unwrap().is_empty());
    }

    #[test]
    fn corrupt_cache_is_reported_not_trusted() {
        let scratch = Scratch::new("corrupt");
        let bad = scratch.path().join(format!(
            "{CACHE_FILE_PREFIX}fmspc-deadbeef{CACHE_FILE_SUFFIX}"
        ));
        std::fs::write(&bad, "{ not json").unwrap();

        match load_newest(scratch.path()) {
            Err(TeeError::CacheCorrupt { path, .. }) => assert_eq!(path, bad),
            other => panic!("expected CacheCorrupt, got {other:?}"),
        }
        assert!(load_by_key(scratch.path(), "fmspc-deadbeef").is_err());
    }

    #[test]
    fn newest_entry_wins_and_corrupt_files_are_skipped() {
        let scratch = Scratch::new("newest");

        let older = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            1_000_000,
            pccs("https://pccs.example"),
        );
        older.save(scratch.path()).unwrap();

        let newer = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            2_000_000,
            pccs("https://pccs.example"),
        );
        newer.save(scratch.path()).unwrap();

        std::fs::write(
            scratch
                .path()
                .join(format!("{CACHE_FILE_PREFIX}junk{CACHE_FILE_SUFFIX}")),
            "nonsense",
        )
        .unwrap();

        let loaded = load_newest(scratch.path()).unwrap().unwrap();
        assert_eq!(loaded.fetched_at_unix_us, 2_000_000);
    }

    #[test]
    fn cache_key_uses_fmspc_when_available_and_hashes_otherwise() {
        let with_fmspc = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            0,
            pccs("https://pccs.example"),
        );
        assert_eq!(with_fmspc.fmspc().as_deref(), Some("00906EA10000"));
        assert_eq!(with_fmspc.cache_key(), "fmspc-00906ea10000");

        let without = CachedCollateral::new(
            collateral_with_tcb_info("not json at all"),
            0,
            pccs("https://pccs.example"),
        );
        assert!(without.fmspc().is_none());
        let key = without.cache_key();
        assert!(key.starts_with("tcbinfo-"), "unexpected key {key}");
        assert_eq!(key, without.cache_key(), "fallback key must be stable");
    }

    #[test]
    fn timestamps_render_as_rfc3339() {
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            1_700_000_000_000_000,
            pccs("https://pccs.example"),
        );
        assert_eq!(
            entry.fetched_at_rfc3339().as_deref(),
            Some("2023-11-14T22:13:20+00:00")
        );
    }

    #[test]
    fn list_cache_files_ignores_cache_index() {
        let scratch = Scratch::new("ignore-index");
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            1_000_000,
            pccs("https://pccs.example"),
        );
        let saved = entry.save(scratch.path()).unwrap();
        assert!(scratch.path().join(CACHE_INDEX_FILE).exists());

        let listed = list_cache_files(scratch.path()).unwrap();
        assert_eq!(listed, vec![saved]);
    }

    #[test]
    fn load_newest_uses_index_for_single_full_parse_and_skips_corrupt_entries() {
        let scratch = Scratch::new("indexed-single-parse");

        // Write 5 distinct valid cache files via save() (which updates cache-index.json).
        for i in 1..=5u64 {
            let entry = CachedCollateral::new(
                collateral_with_tcb_info(&format!(r#"{{"seq":{i}}}"#)),
                i * 1_000_000,
                pccs("https://pccs.example"),
            );
            entry.save(scratch.path()).unwrap();
        }

        // Warm index: 5 index hits, 0 header reads, and only 1 full load.
        let (loaded, stats) = load_newest_with_stats(scratch.path()).unwrap();
        let loaded = loaded.expect("newest entry present");
        assert_eq!(loaded.fetched_at_unix_us, 5_000_000);
        assert!(loaded.is_degraded());
        assert_eq!(stats.index_hits, 5);
        assert_eq!(stats.header_reads, 0);
        assert_eq!(stats.full_loads, 1);

        // Add a corrupt file with a HIGHER fetched_at_unix_us header and a totally unparseable file.
        std::fs::write(
            scratch.path().join(format!(
                "{CACHE_FILE_PREFIX}corrupt-newest{CACHE_FILE_SUFFIX}"
            )),
            r#"{"fetched_at_unix_us": 999999999, "collateral": "invalid"}"#,
        )
        .unwrap();
        std::fs::write(
            scratch
                .path()
                .join(format!("{CACHE_FILE_PREFIX}corrupt-raw{CACHE_FILE_SUFFIX}")),
            "{ not json",
        )
        .unwrap();

        // First scan after adding corrupt files: falls back from corrupt-newest to entry 5.
        let (loaded_after_corrupt, stats_corrupt) = load_newest_with_stats(scratch.path()).unwrap();
        let loaded_after_corrupt = loaded_after_corrupt.expect("falls back to valid entry");
        assert_eq!(loaded_after_corrupt.fetched_at_unix_us, 5_000_000);
        assert_eq!(stats_corrupt.index_hits, 5);
        assert_eq!(stats_corrupt.header_reads, 2);
        assert_eq!(stats_corrupt.full_loads, 2);
    }

    #[test]
    fn external_file_modification_invalidates_stale_index_entry() {
        let scratch = Scratch::new("index-invalidate");
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            1_000_000,
            pccs("https://pccs.example"),
        );
        let path = entry.save(scratch.path()).unwrap();

        let (first, first_stats) = load_newest_with_stats(scratch.path()).unwrap();
        assert_eq!(first.unwrap().fetched_at_unix_us, 1_000_000);
        assert_eq!(first_stats.index_hits, 1);
        assert_eq!(first_stats.header_reads, 0);

        // Externally overwrite the file with a different payload length and newer timestamp.
        let mut updated = entry.clone();
        updated.fetched_at_unix_us = 9_000_000;
        updated.collateral.pck_crl_issuer_chain = "updated-issuer-chain-longer".into();
        let json = serde_json::to_string_pretty(&updated).unwrap();
        std::fs::write(&path, json).unwrap();

        let (second, second_stats) = load_newest_with_stats(scratch.path()).unwrap();
        assert_eq!(second.unwrap().fetched_at_unix_us, 9_000_000);
        assert_eq!(second_stats.index_hits, 0);
        assert_eq!(second_stats.header_reads, 1);
        assert_eq!(second_stats.full_loads, 1);

        // Next read uses the refreshed index entry.
        let (third, third_stats) = load_newest_with_stats(scratch.path()).unwrap();
        assert_eq!(third.unwrap().fetched_at_unix_us, 9_000_000);
        assert_eq!(third_stats.index_hits, 1);
        assert_eq!(third_stats.header_reads, 0);
        assert_eq!(third_stats.full_loads, 1);
    }

    #[cfg(unix)]
    #[test]
    fn load_newest_succeeds_in_read_only_directory_without_index() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("readonly-dir");
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_WITH_FMSPC),
            4_200_000,
            pccs("https://pccs.example"),
        );
        let path = scratch.path().join("collateral-direct.json");
        std::fs::write(&path, serde_json::to_string_pretty(&entry).unwrap()).unwrap();

        let orig_perms = std::fs::metadata(scratch.path()).unwrap().permissions();
        std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

        let loaded = load_newest(scratch.path());

        // Restore write permission before asserting so Drop can clean up scratch.
        std::fs::set_permissions(scratch.path(), orig_perms).unwrap();

        let loaded = loaded.unwrap().expect("entry loaded from read-only dir");
        assert_eq!(loaded.fetched_at_unix_us, 4_200_000);
        assert!(loaded.is_degraded());
    }

    #[test]
    fn cache_index_and_file_stamp_reject_unknown_fields() {
        let valid = r#"{"entries":{"collateral-fmspc-00906ea10000.json":{"len":10,"modified_secs":1,"modified_nanos":2,"fetched_at_unix_us":3}}}"#;
        let parsed: CacheIndex = serde_json::from_str(valid).expect("valid index parses");
        assert_eq!(parsed.entries.len(), 1);

        let top_level_extra = r#"{"entries":{},"extra":true}"#;
        assert!(serde_json::from_str::<CacheIndex>(top_level_extra).is_err());

        let nested_extra = r#"{"entries":{"collateral-fmspc-00906ea10000.json":{"len":10,"modified_secs":1,"modified_nanos":2,"fetched_at_unix_us":3,"extra":true}}}"#;
        assert!(serde_json::from_str::<CacheIndex>(nested_extra).is_err());

        let file_stamp_extra = r#"{"len":10,"modified_secs":1,"modified_nanos":2,"extra":true}"#;
        assert!(serde_json::from_str::<FileStamp>(file_stamp_extra).is_err());
    }

    #[test]
    fn write_atomic_syncs_parent_directory_after_rename() {
        let scratch = Scratch::new("parent-dir-sync");
        let target = scratch.path().join("collateral-durability.json");
        let payload = br#"{"durability":"committed-implies-recoverable"}"#;

        let _ = take_synced_parent_dirs();
        write_atomic(&target, payload).expect("write_atomic deve persistir o arquivo");
        assert_eq!(std::fs::read(&target).unwrap(), payload);

        #[cfg(unix)]
        {
            let synced = take_synced_parent_dirs();
            let matching = synced
                .iter()
                .find(|(dir, _)| dir == scratch.path())
                .expect("write_atomic deve sincronizar o diretório-pai após std::fs::rename");
            assert!(
                matching
                    .1
                    .iter()
                    .any(|name| name == "collateral-durability.json"),
                "sync_parent_dir deve executar após rename (entradas observadas: {:?})",
                matching.1
            );
            assert!(
                !matching.1.iter().any(|name| name.contains(".tmp.")),
                "nenhum arquivo temporário pode restar no diretório-pai no momento do sync: {:?}",
                matching.1
            );

            let missing = scratch.path().join("diretorio-inexistente");
            assert!(
                matches!(
                    sync_parent_dir(&missing),
                    Err(TeeError::CacheIo { path, .. }) if path == missing
                ),
                "sync_parent_dir deve falhar fechado com TeeError::CacheIo quando o diretório-pai não pode ser aberto"
            );
        }
    }
}
