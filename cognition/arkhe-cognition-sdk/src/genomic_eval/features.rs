//! Deterministic, integer-only genomic sequence features for `GEN-I6` / `GEN-I7`.
//!
//! Avoids floating-point arithmetic so feature extraction is bit-identical across
//! platforms and toolchains. Pair with `degeneracy::DegeneracyDetector` to catch
//! compositional reward hacking (hyper-GC, homopolymers, low k-mer diversity,
//! CpG drift, and verbatim k-mer memorization/contamination).
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

/// Fixed-order dinucleotide counts: `idx = first_base * 4 + second_base`
/// with `A=0, C=1, G=2, T=3` (e.g., `CG` is index `1*4 + 2 = 6`).
pub const DINUC_ORDER: [&str; 16] = [
    "AA", "AC", "AG", "AT", "CA", "CC", "CG", "CT", "GA", "GC", "GG", "GT", "TA", "TC", "TG", "TT",
];

/// Extracted deterministic metrics for a single uppercase `A/C/G/T` sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceFeatures {
    pub length: usize,
    /// GC fraction in basis points (`0..=10000`).
    pub gc_bps: u16,
    /// Counts of `A, C, G, T` in that order.
    pub base_counts: [usize; 4],
    /// Dinucleotide counts indexed by `first * 4 + second` (`A=0,C=1,G=2,T=3`).
    pub dinuc_counts: [usize; 16],
    /// CpG observed/expected ratio in basis points (`10000 == 1.00`), or `None` if `C==0 || G==0`.
    pub cpg_oe_bps: Option<u32>,
    /// Longest consecutive single-base run (e.g., `"AAA"` => `3`).
    pub max_homopolymer: usize,
    /// Distinct 3-mers divided by total 3-mer windows (`0..=10000`), `None` if `len < 3`.
    pub unique_3mer_bps: Option<u16>,
    /// Distinct 6-mers divided by total 6-mer windows (`0..=10000`), `None` if `len < 6`.
    pub unique_6mer_bps: Option<u16>,
}

/// Pre-registered compositional bounds for enhancer screening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityBounds {
    pub min_len: usize,
    pub max_len: usize,
    pub min_gc_bps: u16,
    pub max_gc_bps: u16,
    pub max_homopolymer: usize,
    pub min_unique_3mer_bps: Option<u16>,
    pub min_unique_6mer_bps: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureError {
    EmptySequence,
    InvalidBase { index: usize, byte: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualityViolation {
    LengthOutOfBounds,
    GcOutOfBounds,
    HomopolymerExceeded,
    Low3merDiversity,
    Low6merDiversity,
}

fn encode_base(b: u8) -> Option<usize> {
    match b {
        b'A' => Some(0),
        b'C' => Some(1),
        b'G' => Some(2),
        b'T' => Some(3),
        _ => None,
    }
}

/// Extracts deterministic sequence features. Rejects empty input and any byte outside `A/C/G/T`.
pub fn extract_features(sequence: &str) -> Result<SequenceFeatures, FeatureError> {
    let bytes = sequence.as_bytes();
    if bytes.is_empty() {
        return Err(FeatureError::EmptySequence);
    }

    let mut base_counts = [0usize; 4];
    let mut dinuc_counts = [0usize; 16];
    let mut max_homopolymer = 0usize;
    let mut cur_run = 0usize;
    let mut prev_code: Option<usize> = None;

    for (index, &b) in bytes.iter().enumerate() {
        let Some(code) = encode_base(b) else {
            return Err(FeatureError::InvalidBase { index, byte: b });
        };
        base_counts[code] += 1;
        if let Some(prev) = prev_code {
            dinuc_counts[prev * 4 + code] += 1;
            if prev == code {
                cur_run += 1;
            } else {
                cur_run = 1;
            }
        } else {
            cur_run = 1;
        }
        if cur_run > max_homopolymer {
            max_homopolymer = cur_run;
        }
        prev_code = Some(code);
    }

    let length = bytes.len();
    let gc = (base_counts[1] + base_counts[2]) as u128;
    let gc_bps = ((gc * 10_000) / length as u128) as u16;

    let c = base_counts[1] as u128;
    let g = base_counts[2] as u128;
    let cpg = dinuc_counts[1 * 4 + 2] as u128;
    let cpg_oe_bps = if c == 0 || g == 0 {
        None
    } else {
        Some(((cpg * length as u128 * 10_000) / (c * g)) as u32)
    };

    Ok(SequenceFeatures {
        length,
        gc_bps,
        base_counts,
        dinuc_counts,
        cpg_oe_bps,
        max_homopolymer,
        unique_3mer_bps: unique_kmer_ratio_bps(bytes, 3),
        unique_6mer_bps: unique_kmer_ratio_bps(bytes, 6),
    })
}

fn unique_kmer_ratio_bps(bytes: &[u8], k: usize) -> Option<u16> {
    if k == 0 || bytes.len() < k {
        return None;
    }
    let total = bytes.len() - k + 1;
    let unique: BTreeSet<&[u8]> = bytes.windows(k).collect();
    Some(((unique.len() as u128 * 10_000) / total as u128) as u16)
}

/// Checks extracted features against pre-registered bounds (fail-closed).
pub fn check_quality(
    features: &SequenceFeatures,
    bounds: &QualityBounds,
) -> Result<(), Vec<QualityViolation>> {
    let mut violations = Vec::new();
    if features.length < bounds.min_len || features.length > bounds.max_len {
        violations.push(QualityViolation::LengthOutOfBounds);
    }
    if features.gc_bps < bounds.min_gc_bps || features.gc_bps > bounds.max_gc_bps {
        violations.push(QualityViolation::GcOutOfBounds);
    }
    if features.max_homopolymer > bounds.max_homopolymer {
        violations.push(QualityViolation::HomopolymerExceeded);
    }
    if let Some(min_3) = bounds.min_unique_3mer_bps {
        if features.unique_3mer_bps.is_none_or(|v| v < min_3) {
            violations.push(QualityViolation::Low3merDiversity);
        }
    }
    if let Some(min_6) = bounds.min_unique_6mer_bps {
        if features.unique_6mer_bps.is_none_or(|v| v < min_6) {
            violations.push(QualityViolation::Low6merDiversity);
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Computes `k`-mer overlap against a reference corpus set in basis points (`0..=10000`)
/// for contamination / memorization auditing (`GEN-I7`). Returns `None` on invalid input.
pub fn kmer_overlap_bps(sequence: &str, corpus_kmers: &BTreeSet<String>, k: usize) -> Option<u16> {
    let bytes = sequence.as_bytes();
    if k == 0 || bytes.len() < k || !bytes.iter().all(|b| encode_base(*b).is_some()) {
        return None;
    }
    let windows: BTreeSet<&[u8]> = bytes.windows(k).collect();
    if windows.is_empty() {
        return None;
    }
    let hits = windows
        .iter()
        .filter(|w| {
            std::str::from_utf8(w)
                .ok()
                .is_some_and(|s| corpus_kmers.contains(s))
        })
        .count();
    Some(((hits as u128 * 10_000) / windows.len() as u128) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_balanced_gc_dinuc_and_cpg() {
        let f = extract_features("ACGTACGT").unwrap();
        assert_eq!(f.length, 8);
        assert_eq!(f.gc_bps, 5000);
        assert_eq!(f.base_counts, [2, 2, 2, 2]);
        assert_eq!(f.dinuc_counts[6], 2); // CG occurs twice
        assert_eq!(f.cpg_oe_bps, Some(40_000)); // (2 * 8) / (2 * 2) = 4.0
        assert_eq!(f.max_homopolymer, 1);
    }

    #[test]
    fn catches_hyper_gc_homopolymer_and_low_diversity_reward_hacks() {
        let poly_g = "G".repeat(32);
        let f = extract_features(&poly_g).unwrap();
        assert_eq!(f.gc_bps, 10_000);
        assert_eq!(f.max_homopolymer, 32);
        assert_eq!(f.cpg_oe_bps, None);

        let bounds = QualityBounds {
            min_len: 16,
            max_len: 200,
            min_gc_bps: 3000,
            max_gc_bps: 7000,
            max_homopolymer: 6,
            min_unique_3mer_bps: Some(4000),
            min_unique_6mer_bps: Some(6000),
        };
        let errs = check_quality(&f, &bounds).unwrap_err();
        assert!(errs.contains(&QualityViolation::GcOutOfBounds));
        assert!(errs.contains(&QualityViolation::HomopolymerExceeded));
        assert!(errs.contains(&QualityViolation::Low3merDiversity));
        assert!(errs.contains(&QualityViolation::Low6merDiversity));
    }

    #[test]
    fn rejects_ambiguous_or_lowercase_bases_fail_closed() {
        assert_eq!(extract_features(""), Err(FeatureError::EmptySequence));
        assert_eq!(
            extract_features("ACGN"),
            Err(FeatureError::InvalidBase { index: 3, byte: b'N' })
        );
        assert_eq!(
            extract_features("acgt"),
            Err(FeatureError::InvalidBase { index: 0, byte: b'a' })
        );
    }

    #[test]
    fn computes_kmer_overlap_for_contamination_check() {
        let mut corpus = BTreeSet::new();
        corpus.insert("ACGTAC".to_string());
        corpus.insert("CGTACG".to_string());
        // "ACGTACGT" has 3 unique 6-mers: ACGTAC, CGTACG, GTACGT -> 2/3 hit = 6666 bps
        assert_eq!(kmer_overlap_bps("ACGTACGT", &corpus, 6), Some(6666));
        assert_eq!(kmer_overlap_bps("ACGTACGT", &corpus, 0), None);
        assert_eq!(kmer_overlap_bps("ACGTACGN", &corpus, 6), None);
    }
}
