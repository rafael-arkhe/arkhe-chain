#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcrVerdict {
    Match,
    Mismatch,
    Rejected,
    Unmeasured,
}

pub struct Tpm2Context;

impl Tpm2Context {
    /// Compares an expected PCR digest with a measurement supplied by the caller.
    /// Without a measurement this stays closed: a non-empty expected hash is not a quote.
    pub fn check_pcr(
        &self,
        pcr_index: u32,
        expected_hash: &[u8],
        measured: Option<&[u8]>,
    ) -> PcrVerdict {
        if pcr_index >= 24 || expected_hash.is_empty() {
            return PcrVerdict::Rejected;
        }
        match measured {
            None => PcrVerdict::Unmeasured,
            Some(value) if value == expected_hash => PcrVerdict::Match,
            Some(_) => PcrVerdict::Mismatch,
        }
    }

    pub fn verify_pcr(&self, pcr_index: u32, expected_hash: &[u8]) -> bool {
        self.check_pcr(pcr_index, expected_hash, None) == PcrVerdict::Match
    }
}
