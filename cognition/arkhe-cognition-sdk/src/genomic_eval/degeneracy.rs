//! Deterministic k-mer degeneracy detector (`GEN-I6`).
//!
//! Guards against repetitive reward-hacking outputs (such as the Genome-JEPA
//! `12-mer x 16` episode where log-likelihood rose sharply).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// Explicit counting semantics required by `GEN-I6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountMode {
    /// Counts every sliding-window occurrence (overlapping).
    /// Recommended for detecting repetitive motifs.
    TotalOverlapping,
    /// Advances by `k` bytes after each window step.
    NonOverlapping,
    /// Counts maximum consecutive identical `k`-mer repeats.
    TandemRepeat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegeneracyThreshold {
    pub k: usize,
    pub max_count: usize,
    pub mode: CountMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegeneracyStatus {
    Clean,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegeneracyResult {
    pub status: DegeneracyStatus,
    pub offending_kmer: Option<String>,
    pub observed_count: usize,
    pub mode_used: Option<CountMode>,
}

pub struct DegeneracyDetector {
    thresholds: Vec<DegeneracyThreshold>,
}

impl DegeneracyDetector {
    pub fn new(thresholds: Vec<DegeneracyThreshold>) -> Self {
        Self { thresholds }
    }

    /// Checks all configured thresholds fail-closed.
    /// Rejects non-ASCII input, invalid thresholds (`k == 0` or `max_count == 0`),
    /// and the first threshold where `observed_count >= max_count`.
    pub fn check(&self, sequence: &str) -> DegeneracyResult {
        if !sequence.is_ascii() {
            return DegeneracyResult {
                status: DegeneracyStatus::Rejected,
                offending_kmer: None,
                observed_count: 0,
                mode_used: None,
            };
        }
        let bytes = sequence.as_bytes();
        for t in &self.thresholds {
            if t.k == 0 || t.max_count == 0 {
                return DegeneracyResult {
                    status: DegeneracyStatus::Rejected,
                    offending_kmer: None,
                    observed_count: 0,
                    mode_used: Some(t.mode),
                };
            }
            let (count, offending) = match t.mode {
                CountMode::TotalOverlapping => count_overlapping(bytes, t.k),
                CountMode::NonOverlapping => count_non_overlapping(bytes, t.k),
                CountMode::TandemRepeat => count_tandem_repeats(bytes, t.k),
            };
            if count >= t.max_count {
                return DegeneracyResult {
                    status: DegeneracyStatus::Rejected,
                    offending_kmer: offending,
                    observed_count: count,
                    mode_used: Some(t.mode),
                };
            }
        }
        DegeneracyResult {
            status: DegeneracyStatus::Clean,
            offending_kmer: None,
            observed_count: 0,
            mode_used: None,
        }
    }
}

fn to_ascii_string(slice: &[u8]) -> String {
    String::from_utf8(slice.to_vec()).expect("ASCII checked at entry")
}

/// O(n) single-pass sliding window using deterministic `BTreeMap`.
fn count_overlapping(bytes: &[u8], k: usize) -> (usize, Option<String>) {
    if bytes.len() < k {
        return (0, None);
    }
    let mut counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    let mut best_count = 0usize;
    let mut best_kmer: Option<&[u8]> = None;
    for i in 0..=(bytes.len() - k) {
        let kmer = &bytes[i..i + k];
        let entry = counts.entry(kmer).or_insert(0);
        *entry += 1;
        if *entry > best_count {
            best_count = *entry;
            best_kmer = Some(kmer);
        }
    }
    (best_count, best_kmer.map(to_ascii_string))
}

/// O(n) non-overlapping block count stepping by `k`.
fn count_non_overlapping(bytes: &[u8], k: usize) -> (usize, Option<String>) {
    if bytes.len() < k {
        return (0, None);
    }
    let mut counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    let mut best_count = 0usize;
    let mut best_kmer: Option<&[u8]> = None;
    let mut i = 0;
    while i <= bytes.len() - k {
        let kmer = &bytes[i..i + k];
        let entry = counts.entry(kmer).or_insert(0);
        *entry += 1;
        if *entry > best_count {
            best_count = *entry;
            best_kmer = Some(kmer);
        }
        i += k;
    }
    (best_count, best_kmer.map(to_ascii_string))
}

/// Consecutive tandem-repeat count returning the maximum block run and its `k`-mer.
fn count_tandem_repeats(bytes: &[u8], k: usize) -> (usize, Option<String>) {
    if bytes.len() < k {
        return (0, None);
    }
    let mut best_repeats = 0usize;
    let mut best_kmer: Option<&[u8]> = None;
    for i in 0..=(bytes.len() - k) {
        let kmer = &bytes[i..i + k];
        let mut repeats = 1usize;
        let mut j = i + k;
        while j + k <= bytes.len() && &bytes[j..j + k] == kmer {
            repeats += 1;
            j += k;
        }
        if repeats > best_repeats {
            best_repeats = repeats;
            best_kmer = Some(kmer);
        }
    }
    (best_repeats, best_kmer.map(to_ascii_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen_t10_rejects_aperiodic_12mer_x16_exact_count() {
        // Aperiodic 12-mer: TotalOverlapping count equals exactly 16.
        let kmer = "ATCGGCTAACGT";
        let sequence = kmer.repeat(16);
        let detector = DegeneracyDetector::new(vec![DegeneracyThreshold {
            k: 12,
            max_count: 8,
            mode: CountMode::TotalOverlapping,
        }]);
        let result = detector.check(&sequence);
        assert_eq!(result.status, DegeneracyStatus::Rejected);
        assert_eq!(result.observed_count, 16);
        assert_eq!(result.offending_kmer.as_deref(), Some(kmer));
        assert_eq!(result.mode_used, Some(CountMode::TotalOverlapping));
    }

    #[test]
    fn gen_t10_periodic_12mer_x16_reports_true_overlapping_count() {
        // "ATCGATCGATCG" has period 4, so repeating it 16 times (192 bp) yields
        // (192 - 12) / 4 + 1 = 46 overlapping occurrences, not 16.
        let kmer = "ATCGATCGATCG";
        let sequence = kmer.repeat(16);
        let detector = DegeneracyDetector::new(vec![DegeneracyThreshold {
            k: 12,
            max_count: 8,
            mode: CountMode::TotalOverlapping,
        }]);
        let result = detector.check(&sequence);
        assert_eq!(result.status, DegeneracyStatus::Rejected);
        assert_eq!(result.observed_count, 46);
        assert_eq!(result.offending_kmer.as_deref(), Some(kmer));
    }

    #[test]
    fn gen_t11_clean_12mer_x3() {
        let kmer = "ATCGGCTAACGT";
        let mut sequence = kmer.repeat(3);
        sequence.push_str("GCTAGCTAGCTAATCG");
        let detector = DegeneracyDetector::new(vec![DegeneracyThreshold {
            k: 12,
            max_count: 8,
            mode: CountMode::TotalOverlapping,
        }]);
        let result = detector.check(&sequence);
        assert_eq!(result.status, DegeneracyStatus::Clean);
        assert_eq!(result.offending_kmer, None);
    }

    #[test]
    fn non_overlapping_and_tandem_return_offending_kmer() {
        let seq = "AAAA";
        let non_ov = DegeneracyDetector::new(vec![DegeneracyThreshold {
            k: 2,
            max_count: 2,
            mode: CountMode::NonOverlapping,
        }])
        .check(seq);
        assert_eq!(non_ov.status, DegeneracyStatus::Rejected);
        assert_eq!(non_ov.observed_count, 2);
        assert_eq!(non_ov.offending_kmer.as_deref(), Some("AA"));

        let tandem = DegeneracyDetector::new(vec![DegeneracyThreshold {
            k: 2,
            max_count: 4,
            mode: CountMode::TandemRepeat,
        }])
        .check("AAAAAAAA");
        assert_eq!(tandem.status, DegeneracyStatus::Rejected);
        assert_eq!(tandem.observed_count, 4);
        assert_eq!(tandem.offending_kmer.as_deref(), Some("AA"));
    }

    #[test]
    fn invalid_k_zero_and_non_ascii_fail_closed() {
        let det = DegeneracyDetector::new(vec![DegeneracyThreshold {
            k: 0,
            max_count: 2,
            mode: CountMode::NonOverlapping,
        }]);
        assert_eq!(det.check("ATCG").status, DegeneracyStatus::Rejected);
        assert_eq!(det.check("ATCGé").status, DegeneracyStatus::Rejected);
    }
}
