//! Digest-pinned, fail-closed loader for pre-registered `QualityBounds` (`GEN-I4`).
//!
//! Uses a strict `key = value` subset (valid TOML) so `arkhe-cognition-sdk` stays
//! dependency-free while guaranteeing that any post-hoc edit to thresholds breaks
//! the pinned `Digest32`.
#![forbid(unsafe_code)]

use crate::genomic_eval::features::QualityBounds;
use arkhe_core::Digest32;
use std::collections::BTreeMap;

pub const QUALITY_BOUNDS_DOMAIN: &[u8] = b"AKG:GENOMIC:QUALITY_BOUNDS:v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedQualityBounds {
    pub bounds: QualityBounds,
    pub digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    DigestMismatch,
    ZeroExpectedDigest,
    InvalidLine { line: usize },
    DuplicateKey(String),
    UnknownKey(String),
    MissingKey(&'static str),
    InvalidValue(&'static str),
    InvalidBounds(&'static str),
}

/// Computes the canonical BLAKE3 digest over raw config bytes (`GEN-I4`).
pub fn config_digest(raw: &[u8]) -> Digest32 {
    Digest32::blake3(QUALITY_BOUNDS_DOMAIN, raw)
}

/// Verifies `raw` against `expected_digest` before parsing strict TOML `key = value` entries.
pub fn load_pinned_quality_bounds(
    raw: &str,
    expected_digest: Digest32,
) -> Result<PinnedQualityBounds, ConfigError> {
    if expected_digest == Digest32::ZERO {
        return Err(ConfigError::ZeroExpectedDigest);
    }
    let actual = config_digest(raw.as_bytes());
    if actual != expected_digest {
        return Err(ConfigError::DigestMismatch);
    }

    let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
    for (idx, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line == "[quality_bounds]" {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(ConfigError::InvalidLine { line: idx + 1 });
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            return Err(ConfigError::InvalidLine { line: idx + 1 });
        }
        if !matches!(
            key,
            "min_len"
                | "max_len"
                | "min_gc_bps"
                | "max_gc_bps"
                | "max_homopolymer"
                | "min_unique_3mer_bps"
                | "min_unique_6mer_bps"
        ) {
            return Err(ConfigError::UnknownKey(key.to_string()));
        }
        if kv.insert(key, val).is_some() {
            return Err(ConfigError::DuplicateKey(key.to_string()));
        }
    }

    let parse_usize = |k: &'static str| -> Result<usize, ConfigError> {
        kv.get(k)
            .ok_or(ConfigError::MissingKey(k))?
            .parse::<usize>()
            .map_err(|_| ConfigError::InvalidValue(k))
    };
    let parse_u16 = |k: &'static str| -> Result<u16, ConfigError> {
        kv.get(k)
            .ok_or(ConfigError::MissingKey(k))?
            .parse::<u16>()
            .map_err(|_| ConfigError::InvalidValue(k))
    };
    let parse_opt_u16 = |k: &'static str| -> Result<Option<u16>, ConfigError> {
        match kv.get(k) {
            None => Ok(None),
            Some(v) => {
                let n = v.parse::<u16>().map_err(|_| ConfigError::InvalidValue(k))?;
                if n > 10_000 {
                    return Err(ConfigError::InvalidBounds(k));
                }
                Ok(Some(n))
            }
        }
    };

    let bounds = QualityBounds {
        min_len: parse_usize("min_len")?,
        max_len: parse_usize("max_len")?,
        min_gc_bps: parse_u16("min_gc_bps")?,
        max_gc_bps: parse_u16("max_gc_bps")?,
        max_homopolymer: parse_usize("max_homopolymer")?,
        min_unique_3mer_bps: parse_opt_u16("min_unique_3mer_bps")?,
        min_unique_6mer_bps: parse_opt_u16("min_unique_6mer_bps")?,
    };

    if bounds.min_len == 0 || bounds.min_len > bounds.max_len {
        return Err(ConfigError::InvalidBounds("min_len/max_len"));
    }
    if bounds.min_gc_bps > bounds.max_gc_bps || bounds.max_gc_bps > 10_000 {
        return Err(ConfigError::InvalidBounds("min_gc_bps/max_gc_bps"));
    }
    if bounds.max_homopolymer == 0 {
        return Err(ConfigError::InvalidBounds("max_homopolymer"));
    }

    Ok(PinnedQualityBounds {
        bounds,
        digest: actual,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# Example pre-registered enhancer quality bounds (GEN-I4)
[quality_bounds]
min_len = 180
max_len = 220
min_gc_bps = 3500
max_gc_bps = 6500
max_homopolymer = 6
min_unique_3mer_bps = 2500
min_unique_6mer_bps = 6000
";

    #[test]
    fn loads_valid_pinned_bounds() {
        let pin = config_digest(SAMPLE.as_bytes());
        let loaded = load_pinned_quality_bounds(SAMPLE, pin).unwrap();
        assert_eq!(loaded.digest, pin);
        assert_eq!(loaded.bounds.min_len, 180);
        assert_eq!(loaded.bounds.max_gc_bps, 6500);
        assert_eq!(loaded.bounds.min_unique_6mer_bps, Some(6000));
    }

    #[test]
    fn rejects_tampered_or_zero_digest() {
        let pin = config_digest(SAMPLE.as_bytes());
        let tampered = SAMPLE.replace("6500", "7000");
        assert_eq!(
            load_pinned_quality_bounds(&tampered, pin),
            Err(ConfigError::DigestMismatch)
        );
        assert_eq!(
            load_pinned_quality_bounds(SAMPLE, Digest32::ZERO),
            Err(ConfigError::ZeroExpectedDigest)
        );
    }

    #[test]
    fn rejects_unknown_duplicate_and_out_of_range_values() {
        let unknown = format!("{SAMPLE}extra_field = 1\n");
        assert!(matches!(
            load_pinned_quality_bounds(&unknown, config_digest(unknown.as_bytes())),
            Err(ConfigError::UnknownKey(_))
        ));

        let dup = format!("{SAMPLE}min_len = 180\n");
        assert!(matches!(
            load_pinned_quality_bounds(&dup, config_digest(dup.as_bytes())),
            Err(ConfigError::DuplicateKey(_))
        ));

        let bad_gc = SAMPLE.replace("6500", "10001");
        assert_eq!(
            load_pinned_quality_bounds(&bad_gc, config_digest(bad_gc.as_bytes())),
            Err(ConfigError::InvalidBounds("min_gc_bps/max_gc_bps"))
        );
    }
}
