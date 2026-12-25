//! Minimum online evidence-retention policy. No purge is introduced here.
//! Append-only roles still cannot delete, even after this minimum expires.
use serde::{Deserialize, Serialize};
use std::fmt;

// Conservative day bounds: any twelve calendar months <= 366 days,
// any three calendar months <= 92 days. These are local policy defaults,
// not a finding of PCI applicability or operational compliance.
pub const MIN_RETENTION_DAYS: u32 = 366;
pub const MIN_IMMEDIATE_DAYS: u32 = 92;

/// Posição lógica monotônica baseada exclusivamente na tupla `(protocol_epoch, commit_seq)`.
///
/// Jamais depende de `wall-clock` para ordenação ou decisões de vacuum/reclaim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LogicalCommitPosition {
    pub protocol_epoch: u64,
    pub commit_seq: u64,
}

impl LogicalCommitPosition {
    /// Constrói uma posição lógica validada exigindo `protocol_epoch >= 1`.
    pub fn new(protocol_epoch: u64, commit_seq: u64) -> Result<Self, WatermarkError> {
        if protocol_epoch == 0 {
            return Err(WatermarkError::InvalidProtocolEpoch);
        }
        Ok(Self {
            protocol_epoch,
            commit_seq,
        })
    }
}

/// Erros fail-closed de validação e avanço do [`SafeReclaimWatermark`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatermarkError {
    /// `protocol_epoch` deve ser maior ou igual a 1.
    InvalidProtocolEpoch,
    /// Tentativa de regressão da marca d'água segura de reclaim.
    Regression {
        current: LogicalCommitPosition,
        proposed: LogicalCommitPosition,
    },
    /// Marca d'água proposta ultrapassa a fronteira ancorada confirmada.
    ExceedsAnchoredBoundary {
        proposed: LogicalCommitPosition,
        anchored: LogicalCommitPosition,
    },
}

impl fmt::Display for WatermarkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProtocolEpoch => {
                write!(
                    f,
                    "FAIL_CLOSED: protocol_epoch do SafeReclaimWatermark deve ser >= 1"
                )
            }
            Self::Regression { current, proposed } => write!(
                f,
                "FAIL_CLOSED: regressão de SafeReclaimWatermark rejeitada: ({}, {}) < ({}, {})",
                proposed.protocol_epoch,
                proposed.commit_seq,
                current.protocol_epoch,
                current.commit_seq
            ),
            Self::ExceedsAnchoredBoundary { proposed, anchored } => write!(
                f,
                "FAIL_CLOSED: SafeReclaimWatermark ({}, {}) excede fronteira ancorada ({}, {})",
                proposed.protocol_epoch,
                proposed.commit_seq,
                anchored.protocol_epoch,
                anchored.commit_seq
            ),
        }
    }
}

impl std::error::Error for WatermarkError {}

/// Decisão determinística de elegibilidade para vacuum/reclaim baseada apenas em
/// `(protocol_epoch, commit_seq)` — sem uso de `wall-clock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimDecision {
    /// Posição lógica coberta pela marca d'água segura (`candidate <= watermark`).
    EligibleForReclaim,
    /// Posição lógica ainda protegida (`candidate > watermark`).
    Retain,
}

/// Marca d'água segura de reclaim/vacuum baseada exclusivamente em `(protocol_epoch, commit_seq)`.
///
/// Complementa [`RetentionPolicy`] garantindo que decisões de vacuum jamais dependam de
/// `wall-clock` (evitando reclaim prematuro sob clock skew ou saltos NTP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeReclaimWatermark {
    protocol_epoch: u64,
    commit_seq: u64,
}

impl SafeReclaimWatermark {
    /// Cria um [`SafeReclaimWatermark`] validado exigindo `protocol_epoch >= 1`.
    pub fn new(protocol_epoch: u64, commit_seq: u64) -> Result<Self, WatermarkError> {
        let pos = LogicalCommitPosition::new(protocol_epoch, commit_seq)?;
        Ok(Self {
            protocol_epoch: pos.protocol_epoch,
            commit_seq: pos.commit_seq,
        })
    }

    /// Cria um [`SafeReclaimWatermark`] a partir de uma [`LogicalCommitPosition`].
    pub fn from_position(position: LogicalCommitPosition) -> Result<Self, WatermarkError> {
        Self::new(position.protocol_epoch, position.commit_seq)
    }

    /// Retorna o `protocol_epoch` atual da marca d'água segura.
    #[must_use]
    pub const fn protocol_epoch(&self) -> u64 {
        self.protocol_epoch
    }

    /// Retorna o `commit_seq` atual da marca d'água segura.
    #[must_use]
    pub const fn commit_seq(&self) -> u64 {
        self.commit_seq
    }

    /// Retorna a tupla lógica `(protocol_epoch, commit_seq)` da marca d'água.
    #[must_use]
    pub const fn position(&self) -> LogicalCommitPosition {
        LogicalCommitPosition {
            protocol_epoch: self.protocol_epoch,
            commit_seq: self.commit_seq,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct RetentionPolicy {
    retention_days: u32,
    immediate_access_days: u32,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            retention_days: MIN_RETENTION_DAYS,
            immediate_access_days: MIN_IMMEDIATE_DAYS,
        }
    }
}

impl RetentionPolicy {
    pub fn from_settings(retention: Option<&str>, immediate: Option<&str>) -> Result<Self, String> {
        let retention_days = retention
            .map(str::parse::<u32>)
            .transpose()
            .map_err(|_| "invalid retention days")?
            .unwrap_or(MIN_RETENTION_DAYS);
        let immediate_access_days = immediate
            .map(str::parse::<u32>)
            .transpose()
            .map_err(|_| "invalid immediate-access days")?
            .unwrap_or(MIN_IMMEDIATE_DAYS);
        if retention_days < MIN_RETENTION_DAYS
            || immediate_access_days < MIN_IMMEDIATE_DAYS
            || immediate_access_days > retention_days
        {
            return Err(
                "retention must be >=366 days; immediate access >=92 and <=retention".into(),
            );
        }
        Ok(Self {
            retention_days,
            immediate_access_days,
        })
    }

    /// Uses the trusted store admission time, never a producer's claimed timestamp.
    /// Reaching this instant grants no deletion authority.
    pub fn minimum_hold_until(&self, admitted_at_unix: u64) -> Option<u64> {
        admitted_at_unix.checked_add(u64::from(self.retention_days) * 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_cover_twelve_and_three_calendar_months_conservatively() {
        let policy = RetentionPolicy::default();
        assert_eq!(policy.retention_days, 366);
        assert_eq!(policy.immediate_access_days, 92);
        assert_eq!(policy.minimum_hold_until(100), Some(100 + 366 * 86_400));
        assert_eq!(policy.minimum_hold_until(u64::MAX), None);
    }

    #[test]
    fn invalid_or_weaker_settings_fail_instead_of_silently_defaulting() {
        for settings in [
            (Some("365"), None),
            (Some("0"), None),
            (Some("invalid"), None),
            (None, Some("91")),
            (Some("366"), Some("367")),
        ] {
            assert!(RetentionPolicy::from_settings(settings.0, settings.1).is_err());
        }
        assert!(RetentionPolicy::from_settings(Some("730"), Some("180")).is_ok());
    }
}
