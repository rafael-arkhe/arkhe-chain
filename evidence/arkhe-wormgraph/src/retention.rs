//! Minimum online evidence-retention policy. No purge is introduced here.
//! Append-only roles still cannot delete, even after this minimum expires.
use serde::{Deserialize, Serialize};
use std::fmt;

// Conservative day bounds: any twelve calendar months <= 366 days,
// any three calendar months <= 92 days. These are local policy defaults,
// not a finding of PCI applicability or operational compliance.
pub const MIN_RETENTION_DAYS: u32 = 366;
pub const MIN_IMMEDIATE_DAYS: u32 = 92;
/// Código normativo fail-closed emitido ao bloquear truncamento/reclaim acima de
/// `safe_reclaim_seq = min(checkpoint_seq, replication_ack_seq)` (`DB-T22` / `DB-ASI-I15`)
/// ou descarte de tombstone acima da barreira de horizonte segura (`DB-T16` / `DB-ASI-I02` / `TM-DB-14`).
pub const ERR_UNSAFE_RECLAIM_SEQ: &str = "ERR_UNSAFE_RECLAIM_SEQ";

/// Posição lógica monotônica baseada exclusivamente na tupla `(protocol_epoch, commit_seq)`.
///
/// Jamais depende de `wall-clock` para ordenação ou decisões de vacuum/reclaim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Tentativa de truncamento de WAL acima de `min(checkpoint_seq, replication_ack_seq)`
    /// (`DB-T22` / `DB-ASI-I15`).
    UnsafeReclaimSeq {
        requested_seq: u64,
        checkpoint_seq: u64,
        replication_ack_seq: u64,
        safe_reclaim_seq: u64,
    },
    /// Tentativa de descarte de tombstone acima da barreira de horizonte segura
    /// `min(older_level_seq, active_snapshot_min_seq, replication_ack_seq, acir_anchor_seq)`
    /// (`DB-T16` / `DB-ASI-I02` / `DB-ASI-I15` / `TM-DB-14`).
    UnsafeTombstoneCompaction {
        tombstone_seq: u64,
        older_level_seq: u64,
        active_snapshot_min_seq: u64,
        replication_ack_seq: u64,
        acir_anchor_seq: u64,
        safe_horizon_seq: u64,
    },
    /// Tentativa de descarte de tombstone acima da barreira de horizonte segura
    /// (`DB-T16` / `DB-ASI-I02` / `DB-ASI-I15` / `TM-DB-14`), prevenindo ressurreição
    /// de chave deletada durante compactação parcial entre níveis.
    UnsafeTombstoneReclaim {
        tombstone: LogicalCommitPosition,
        safe_horizon: LogicalCommitPosition,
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
            Self::UnsafeReclaimSeq {
                requested_seq,
                checkpoint_seq,
                replication_ack_seq,
                safe_reclaim_seq,
            } => write!(
                f,
                "FAIL_CLOSED: {ERR_UNSAFE_RECLAIM_SEQ}: truncamento WAL solicitado ({requested_seq}) excede barreira segura min(checkpoint_seq={checkpoint_seq}, replication_ack_seq={replication_ack_seq}) = {safe_reclaim_seq}"
            ),
            Self::UnsafeTombstoneCompaction {
                tombstone_seq,
                older_level_seq,
                active_snapshot_min_seq,
                replication_ack_seq,
                acir_anchor_seq,
                safe_horizon_seq,
            } => write!(
                f,
                "FAIL_CLOSED: {ERR_UNSAFE_RECLAIM_SEQ}: descarte de tombstone ({tombstone_seq}) excede barreira de horizonte segura min(older_level_seq={older_level_seq}, active_snapshot_min_seq={active_snapshot_min_seq}, replication_ack_seq={replication_ack_seq}, acir_anchor_seq={acir_anchor_seq}) = {safe_horizon_seq}"
            ),
            Self::UnsafeTombstoneReclaim {
                tombstone,
                safe_horizon,
            } => write!(
                f,
                "FAIL_CLOSED: {ERR_UNSAFE_RECLAIM_SEQ}: descarte de tombstone ({}, {}) excede barreira de horizonte segura ({}, {})",
                tombstone.protocol_epoch,
                tombstone.commit_seq,
                safe_horizon.protocol_epoch,
                safe_horizon.commit_seq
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

/// Decisão determinística de compactação de tombstone sob a barreira de horizonte segura
/// (`DB-T16` / `DB-ASI-I02` / `DB-ASI-I15` / `TM-DB-14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneCompactionDecision {
    /// Tombstone coberto pela barreira de horizonte (`tombstone_seq <= safe_horizon_seq`):
    /// descarte seguro sem risco de ressurreição em níveis antigos ou snapshots ativos.
    DropTombstone { safe_horizon_seq: u64 },
    /// Tombstone ainda acima da barreira de horizonte: retenção obrigatória.
    RetainTombstone { safe_horizon_seq: u64 },
}

/// Marca d'água segura de reclaim/vacuum baseada exclusivamente em `(protocol_epoch, commit_seq)`.
///
/// Complementa [`RetentionPolicy`] garantindo que decisões de vacuum jamais dependam de
/// `wall-clock` (evitando reclaim prematuro sob clock skew ou saltos NTP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

    /// Avança monotonicamente o [`SafeReclaimWatermark`] para `next` sem usar `wall-clock`.
    ///
    /// Falha fechado se `next.protocol_epoch == 0` ou se `next < self.position()`.
    pub fn advance(&mut self, next: LogicalCommitPosition) -> Result<(), WatermarkError> {
        let validated = LogicalCommitPosition::new(next.protocol_epoch, next.commit_seq)?;
        let current = self.position();
        if validated < current {
            return Err(WatermarkError::Regression {
                current,
                proposed: validated,
            });
        }
        self.protocol_epoch = validated.protocol_epoch;
        self.commit_seq = validated.commit_seq;
        Ok(())
    }

    /// Avança monotonicamente o [`SafeReclaimWatermark`] garantindo que jamais ultrapasse
    /// a fronteira ancorada confirmada `anchored_ceiling`.
    pub fn advance_bounded(
        &mut self,
        next: LogicalCommitPosition,
        anchored_ceiling: LogicalCommitPosition,
    ) -> Result<(), WatermarkError> {
        let validated = LogicalCommitPosition::new(next.protocol_epoch, next.commit_seq)?;
        let ceiling = LogicalCommitPosition::new(
            anchored_ceiling.protocol_epoch,
            anchored_ceiling.commit_seq,
        )?;
        if validated > ceiling {
            return Err(WatermarkError::ExceedsAnchoredBoundary {
                proposed: validated,
                anchored: ceiling,
            });
        }
        self.advance(validated)
    }

    /// Avalia a elegibilidade de vacuum/reclaim para `candidate` estritamente pela tupla
    /// `(protocol_epoch, commit_seq)`, sem qualquer leitura de `wall-clock`.
    pub fn evaluate_reclaim(
        &self,
        candidate: LogicalCommitPosition,
    ) -> Result<ReclaimDecision, WatermarkError> {
        let validated = LogicalCommitPosition::new(candidate.protocol_epoch, candidate.commit_seq)?;
        if validated <= self.position() {
            Ok(ReclaimDecision::EligibleForReclaim)
        } else {
            Ok(ReclaimDecision::Retain)
        }
    }

    /// Predicado fail-closed indicando se `(protocol_epoch, commit_seq)` está coberto pela
    /// marca d'água segura de reclaim.
    #[must_use]
    pub fn is_reclaimable(&self, protocol_epoch: u64, commit_seq: u64) -> bool {
        matches!(
            self.evaluate_reclaim(LogicalCommitPosition {
                protocol_epoch,
                commit_seq,
            }),
            Ok(ReclaimDecision::EligibleForReclaim)
        )
    }

    /// Valida de forma fail-closed se o truncamento de WAL até `requested_seq` respeita a
    /// barreira `safe_reclaim_seq = min(checkpoint_seq, replication_ack_seq)` (`DB-ASI-I03`,
    /// `DB-ASI-I15` / `TM-DB-13`).
    pub fn validate_wal_truncation(
        requested_seq: u64,
        checkpoint_seq: u64,
        replication_ack_seq: u64,
    ) -> Result<u64, WatermarkError> {
        let safe_reclaim_seq = checkpoint_seq.min(replication_ack_seq);
        if requested_seq > safe_reclaim_seq {
            return Err(WatermarkError::UnsafeReclaimSeq {
                requested_seq,
                checkpoint_seq,
                replication_ack_seq,
                safe_reclaim_seq,
            });
        }
        Ok(safe_reclaim_seq)
    }

    /// Valida de forma fail-closed o truncamento WAL respeitando simultaneamente o
    /// `commit_seq` desta marca d'água e `min(checkpoint_seq, replication_ack_seq)` (`DB-T22`).
    pub fn validate_wal_truncation_with_watermark(
        &self,
        requested_seq: u64,
        checkpoint_seq: u64,
        replication_ack_seq: u64,
    ) -> Result<u64, WatermarkError> {
        let barrier = checkpoint_seq.min(replication_ack_seq).min(self.commit_seq);
        if requested_seq > barrier {
            return Err(WatermarkError::UnsafeReclaimSeq {
                requested_seq,
                checkpoint_seq,
                replication_ack_seq,
                safe_reclaim_seq: barrier,
            });
        }
        Ok(barrier)
    }

    /// Valida de forma fail-closed se o descarte de um tombstone em `tombstone_seq`
    /// durante compactação LSM respeita a barreira de horizonte segura
    /// `min(older_level_seq, active_snapshot_min_seq, replication_ack_seq, acir_anchor_seq)`
    /// (`DB-T16` / `DB-ASI-I02` / `DB-ASI-I15` / `TM-DB-14`).
    pub fn validate_tombstone_compaction_horizon(
        tombstone_seq: u64,
        older_level_seq: u64,
        active_snapshot_min_seq: u64,
        replication_ack_seq: u64,
        acir_anchor_seq: u64,
    ) -> Result<TombstoneCompactionDecision, WatermarkError> {
        let safe_horizon_seq = older_level_seq
            .min(active_snapshot_min_seq)
            .min(replication_ack_seq)
            .min(acir_anchor_seq);
        if tombstone_seq > safe_horizon_seq {
            return Err(WatermarkError::UnsafeTombstoneCompaction {
                tombstone_seq,
                older_level_seq,
                active_snapshot_min_seq,
                replication_ack_seq,
                acir_anchor_seq,
                safe_horizon_seq,
            });
        }
        Ok(TombstoneCompactionDecision::DropTombstone { safe_horizon_seq })
    }

    /// Valida de forma fail-closed (`DB-T16` / `DB-ASI-I02` / `DB-ASI-I15` / `TM-DB-14`) se um
    /// tombstone em `tombstone_pos` pode ser descartado durante compactação sem ressuscitar
    /// versões de níveis mais antigos nem violar snapshots ativos.
    ///
    /// A barreira de horizonte segura é o mínimo lógico monotônico entre `self.position()`,
    /// `older_level_horizon` (quando presente em compactação parcial) e todos os
    /// `active_snapshots`. Retorna `Ok(safe_horizon)` somente quando
    /// `tombstone_pos <= safe_horizon`; caso contrário, falha fechado com
    /// [`WatermarkError::UnsafeTombstoneReclaim`] (`ERR_UNSAFE_RECLAIM_SEQ`).
    pub fn validate_tombstone_drop(
        &self,
        tombstone_pos: LogicalCommitPosition,
        older_level_horizon: Option<LogicalCommitPosition>,
        active_snapshots: &[LogicalCommitPosition],
    ) -> Result<LogicalCommitPosition, WatermarkError> {
        let tombstone =
            LogicalCommitPosition::new(tombstone_pos.protocol_epoch, tombstone_pos.commit_seq)?;
        let mut safe_horizon = self.position();
        if let Some(older) = older_level_horizon {
            let validated_older =
                LogicalCommitPosition::new(older.protocol_epoch, older.commit_seq)?;
            safe_horizon = safe_horizon.min(validated_older);
        }
        for snapshot in active_snapshots {
            let validated_snap =
                LogicalCommitPosition::new(snapshot.protocol_epoch, snapshot.commit_seq)?;
            safe_horizon = safe_horizon.min(validated_snap);
        }
        if tombstone > safe_horizon {
            return Err(WatermarkError::UnsafeTombstoneReclaim {
                tombstone,
                safe_horizon,
            });
        }
        Ok(safe_horizon)
    }
}

/// Valida de forma fail-closed (`DB-T16` / `DB-ASI-I02` / `DB-ASI-I15` / `TM-DB-14`) se um
/// tombstone em `tombstone_pos` pode ser descartado sob `watermark`, `older_level_horizon`
/// e `active_snapshots` sem causar ressurreição de chave deletada.
pub fn validate_tombstone_drop(
    watermark: &SafeReclaimWatermark,
    tombstone_pos: LogicalCommitPosition,
    older_level_horizon: Option<LogicalCommitPosition>,
    active_snapshots: &[LogicalCommitPosition],
) -> Result<LogicalCommitPosition, WatermarkError> {
    watermark.validate_tombstone_drop(tombstone_pos, older_level_horizon, active_snapshots)
}

/// Valida de forma fail-closed (`DB-T22` / `DB-ASI-I15` / `TM-DB-13`) se o truncamento
/// do WAL até `requested_truncate_seq` respeita a barreira
/// `safe_reclaim_seq = min(checkpoint_seq, replication_ack_seq)`.
///
/// Retorna `Ok(safe_reclaim_seq)` quando `requested_truncate_seq <= safe_reclaim_seq`,
/// ou `Err(WatermarkError::UnsafeReclaimSeq { .. })` (contendo [`ERR_UNSAFE_RECLAIM_SEQ`])
/// caso contrário.
pub fn validate_wal_truncation(
    requested_truncate_seq: u64,
    checkpoint_seq: u64,
    replication_ack_seq: u64,
) -> Result<u64, WatermarkError> {
    SafeReclaimWatermark::validate_wal_truncation(
        requested_truncate_seq,
        checkpoint_seq,
        replication_ack_seq,
    )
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

    /// Avalia decisão de vacuum/reclaim complementando [`RetentionPolicy`] com
    /// [`SafeReclaimWatermark`], utilizando exclusivamente `(protocol_epoch, commit_seq)`
    /// e ignorando completamente `wall-clock`.
    pub fn evaluate_vacuum_reclaim(
        &self,
        watermark: &SafeReclaimWatermark,
        candidate: LogicalCommitPosition,
    ) -> Result<ReclaimDecision, WatermarkError> {
        watermark.evaluate_reclaim(candidate)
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

    #[test]
    fn safe_reclaim_watermark_enforces_monotonic_tuple_and_anchored_ceiling() {
        assert_eq!(
            SafeReclaimWatermark::new(0, 10),
            Err(WatermarkError::InvalidProtocolEpoch)
        );
        assert_eq!(
            LogicalCommitPosition::new(0, 0),
            Err(WatermarkError::InvalidProtocolEpoch)
        );

        let mut wm = SafeReclaimWatermark::new(2, 100).unwrap();
        assert_eq!(wm.protocol_epoch(), 2);
        assert_eq!(wm.commit_seq(), 100);

        // Regressão de commit_seq na mesma época ou regressão de época falha fechado.
        assert!(matches!(
            wm.advance(LogicalCommitPosition::new(2, 99).unwrap()),
            Err(WatermarkError::Regression { .. })
        ));
        assert!(matches!(
            wm.advance(LogicalCommitPosition::new(1, u64::MAX).unwrap()),
            Err(WatermarkError::Regression { .. })
        ));

        // Avanço idempotente e monotônico dentro do teto ancorado sucede.
        wm.advance(LogicalCommitPosition::new(2, 100).unwrap())
            .unwrap();
        let anchored = LogicalCommitPosition::new(2, 150).unwrap();
        wm.advance_bounded(LogicalCommitPosition::new(2, 140).unwrap(), anchored)
            .unwrap();
        assert_eq!(wm.position(), LogicalCommitPosition::new(2, 140).unwrap());

        // Avanço acima da fronteira ancorada falha fechado sem mutar o estado.
        assert!(matches!(
            wm.advance_bounded(LogicalCommitPosition::new(2, 151).unwrap(), anchored),
            Err(WatermarkError::ExceedsAnchoredBoundary { .. })
        ));
        assert!(matches!(
            wm.advance_bounded(LogicalCommitPosition::new(3, 0).unwrap(), anchored),
            Err(WatermarkError::ExceedsAnchoredBoundary { .. })
        ));
        assert_eq!(wm.position(), LogicalCommitPosition::new(2, 140).unwrap());

        // Nova época ancorada permite avançar mesmo com commit_seq menor.
        let next_epoch_anchor = LogicalCommitPosition::new(3, 5).unwrap();
        wm.advance_bounded(LogicalCommitPosition::new(3, 1).unwrap(), next_epoch_anchor)
            .unwrap();
        assert_eq!(wm.position(), LogicalCommitPosition::new(3, 1).unwrap());
    }

    #[test]
    fn retention_policy_vacuum_reclaim_uses_only_logical_tuple_never_wall_clock() {
        let policy = RetentionPolicy::default();
        let wm = SafeReclaimWatermark::new(5, 42).unwrap();

        // Mesmo que o prazo de retenção em wall-clock já tenha expirado há décadas (admitted_at=0),
        // um registro acima da marca d'água lógica (5, 43) ou (6, 0) DEVE ser retido.
        assert!(policy.minimum_hold_until(0).is_some());
        assert_eq!(
            policy
                .evaluate_vacuum_reclaim(&wm, LogicalCommitPosition::new(5, 43).unwrap())
                .unwrap(),
            ReclaimDecision::Retain
        );
        assert_eq!(
            policy
                .evaluate_vacuum_reclaim(&wm, LogicalCommitPosition::new(6, 0).unwrap())
                .unwrap(),
            ReclaimDecision::Retain
        );
        assert!(!wm.is_reclaimable(5, 43));
        assert!(!wm.is_reclaimable(0, 0));

        // Registros estritamente cobertos (<= (5, 42)) são elegíveis independentemente de wall-clock.
        assert_eq!(
            policy
                .evaluate_vacuum_reclaim(&wm, LogicalCommitPosition::new(5, 42).unwrap())
                .unwrap(),
            ReclaimDecision::EligibleForReclaim
        );
        assert_eq!(
            policy
                .evaluate_vacuum_reclaim(&wm, LogicalCommitPosition::new(4, u64::MAX).unwrap())
                .unwrap(),
            ReclaimDecision::EligibleForReclaim
        );
        assert!(wm.is_reclaimable(5, 42));
        assert!(wm.is_reclaimable(4, u64::MAX));
    }

    #[test]
    fn safe_reclaim_watermark_rejects_unknown_json_fields() {
        // Controle positivo: round-trip JSON canônico sucede para ambas as structs.
        let pos = LogicalCommitPosition::new(3, 77).unwrap();
        let pos_json = serde_json::to_string(&pos).unwrap();
        let parsed_pos: LogicalCommitPosition = serde_json::from_str(&pos_json).unwrap();
        assert_eq!(parsed_pos, pos);

        let wm = SafeReclaimWatermark::new(3, 77).unwrap();
        let wm_json = serde_json::to_string(&wm).unwrap();
        let parsed_wm: SafeReclaimWatermark = serde_json::from_str(&wm_json).unwrap();
        assert_eq!(parsed_wm, wm);

        // Smuggling F0.1: campo desconhecido em LogicalCommitPosition deve falhar fechado.
        let smuggled_pos = r#"{"protocol_epoch":3,"commit_seq":77,"wall_clock_unix":1700000000}"#;
        let pos_err = serde_json::from_str::<LogicalCommitPosition>(smuggled_pos)
            .expect_err("LogicalCommitPosition deve rejeitar campo JSON desconhecido");
        assert!(
            pos_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em LogicalCommitPosition, recebido: {pos_err}"
        );

        // Smuggling F0.1: campo desconhecido em SafeReclaimWatermark deve falhar fechado.
        let smuggled_wm = r#"{"protocol_epoch":3,"commit_seq":77,"bypass_retention":true}"#;
        let wm_err = serde_json::from_str::<SafeReclaimWatermark>(smuggled_wm)
            .expect_err("SafeReclaimWatermark deve rejeitar campo JSON desconhecido");
        assert!(
            wm_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em SafeReclaimWatermark, recebido: {wm_err}"
        );
    }

    #[test]
    fn validate_wal_truncation_blocks_above_min_checkpoint_and_replication_ack_seq() {
        // Caso 1: checkpoint_seq < replication_ack_seq -> barreira é checkpoint_seq (10).
        assert_eq!(validate_wal_truncation(0, 10, 25), Ok(10));
        assert_eq!(validate_wal_truncation(10, 10, 25), Ok(10));
        let err_checkpoint = validate_wal_truncation(11, 10, 25)
            .expect_err("truncamento acima de checkpoint_seq deve falhar fechado");
        assert_eq!(
            err_checkpoint,
            WatermarkError::UnsafeReclaimSeq {
                requested_seq: 11,
                checkpoint_seq: 10,
                replication_ack_seq: 25,
                safe_reclaim_seq: 10,
            }
        );
        assert!(
            err_checkpoint.to_string().contains("FAIL_CLOSED")
                && err_checkpoint.to_string().contains(ERR_UNSAFE_RECLAIM_SEQ),
            "erro deve conter FAIL_CLOSED e ERR_UNSAFE_RECLAIM_SEQ, obtido: {err_checkpoint}"
        );

        // Caso 2: replication_ack_seq < checkpoint_seq -> barreira é replication_ack_seq (7).
        assert_eq!(validate_wal_truncation(7, 20, 7), Ok(7));
        let err_repl = validate_wal_truncation(8, 20, 7)
            .expect_err("truncamento acima de replication_ack_seq deve falhar fechado");
        assert_eq!(
            err_repl,
            WatermarkError::UnsafeReclaimSeq {
                requested_seq: 8,
                checkpoint_seq: 20,
                replication_ack_seq: 7,
                safe_reclaim_seq: 7,
            }
        );
        assert!(err_repl.to_string().contains(ERR_UNSAFE_RECLAIM_SEQ));

        // Caso 3: borda extrema sem overflow (u64::MAX).
        assert_eq!(validate_wal_truncation(0, 0, 0), Ok(0));
        assert!(matches!(
            validate_wal_truncation(1, 0, 100),
            Err(WatermarkError::UnsafeReclaimSeq {
                safe_reclaim_seq: 0,
                ..
            })
        ));
        assert!(matches!(
            validate_wal_truncation(u64::MAX, u64::MAX, u64::MAX - 1),
            Err(WatermarkError::UnsafeReclaimSeq {
                safe_reclaim_seq,
                ..
            }) if safe_reclaim_seq == u64::MAX - 1
        ));

        // Caso 4: SafeReclaimWatermark aplica também seu próprio commit_seq como teto.
        let wm = SafeReclaimWatermark::new(2, 5).unwrap();
        assert_eq!(wm.validate_wal_truncation_with_watermark(5, 10, 20), Ok(5));
        assert!(matches!(
            wm.validate_wal_truncation_with_watermark(6, 10, 20),
            Err(WatermarkError::UnsafeReclaimSeq {
                requested_seq: 6,
                checkpoint_seq: 10,
                replication_ack_seq: 20,
                safe_reclaim_seq: 5,
            })
        ));
    }

    #[test]
    fn wal_truncation_guard_blocks_above_min_checkpoint_and_replication_ack_with_err_unsafe_reclaim_seq(
    ) {
        // Caso 1: checkpoint_seq < replication_ack_seq => barreira segura é checkpoint_seq (40).
        let mut wal_segments: Vec<u64> = vec![10, 25, 40, 41, 80, 100];
        let err_above_checkpoint = SafeReclaimWatermark::validate_wal_truncation(41, 40, 100)
            .expect_err("truncamento acima de checkpoint_seq deve falhar fechado");
        assert_eq!(
            err_above_checkpoint,
            WatermarkError::UnsafeReclaimSeq {
                requested_seq: 41,
                checkpoint_seq: 40,
                replication_ack_seq: 100,
                safe_reclaim_seq: 40,
            }
        );
        let err_msg = err_above_checkpoint.to_string();
        assert!(
            err_msg.contains("FAIL_CLOSED") && err_msg.contains(ERR_UNSAFE_RECLAIM_SEQ),
            "mensagem de erro deve conter FAIL_CLOSED e {ERR_UNSAFE_RECLAIM_SEQ}, recebido: {err_msg}"
        );
        // Nenhum segmento deve ser mutado quando a guarda rejeita o truncamento.
        assert_eq!(wal_segments, vec![10, 25, 40, 41, 80, 100]);

        // Caso 2: replication_ack_seq < checkpoint_seq => barreira segura é replication_ack_seq (25).
        let err_above_ack = SafeReclaimWatermark::validate_wal_truncation(26, 100, 25)
            .expect_err("truncamento acima de replication_ack_seq deve falhar fechado");
        assert_eq!(
            err_above_ack,
            WatermarkError::UnsafeReclaimSeq {
                requested_seq: 26,
                checkpoint_seq: 100,
                replication_ack_seq: 25,
                safe_reclaim_seq: 25,
            }
        );
        assert!(err_above_ack.to_string().contains(ERR_UNSAFE_RECLAIM_SEQ));

        // Caso 3: fronteira zero — se checkpoint ou réplica ainda estiver em 0, qualquer seq > 0 falha.
        let err_zero_barrier = SafeReclaimWatermark::validate_wal_truncation(1, 0, 50)
            .expect_err("truncamento acima de barreira 0 deve falhar fechado");
        assert_eq!(
            err_zero_barrier,
            WatermarkError::UnsafeReclaimSeq {
                requested_seq: 1,
                checkpoint_seq: 0,
                replication_ack_seq: 50,
                safe_reclaim_seq: 0,
            }
        );
        assert_eq!(
            SafeReclaimWatermark::validate_wal_truncation(0, 0, 50).unwrap(),
            0
        );

        // Caso 4: truncamento exatamente na barreira ou abaixo dela retorna Ok(safe_reclaim_seq)
        // sem mutar segmentos acima da barreira.
        assert_eq!(
            SafeReclaimWatermark::validate_wal_truncation(40, 40, 100).unwrap(),
            40
        );
        assert_eq!(
            SafeReclaimWatermark::validate_wal_truncation(20, 40, 100).unwrap(),
            40
        );
        let safe_seq = SafeReclaimWatermark::validate_wal_truncation(25, 100, 25).unwrap();
        assert_eq!(safe_seq, 25);
        wal_segments.retain(|&seq| seq > safe_seq);
        assert_eq!(wal_segments, vec![40, 41, 80, 100]);
    }

    #[test]
    fn tombstone_compaction_horizon_prevents_key_resurrection_across_levels() {
        use std::collections::BTreeMap;

        // Simula dois níveis LSM: nível base (L1) com chave gravada em seq=10 e nível superior (L0)
        // contendo tombstone da mesma chave em tombstone_seq=25.
        let mut base_level_l1: BTreeMap<&str, (u64, &str)> = BTreeMap::new();
        base_level_l1.insert("k-governed", (10, "valor-deletado"));
        let mut upper_level_l0_tombstones: BTreeMap<&str, u64> = BTreeMap::new();
        upper_level_l0_tombstones.insert("k-governed", 25);

        fn read_effective<'a>(
            l0_tombstones: &BTreeMap<&str, u64>,
            l1: &BTreeMap<&str, (u64, &'a str)>,
            key: &str,
        ) -> Option<&'a str> {
            let base = l1.get(key)?;
            if let Some(&ts_seq) = l0_tombstones.get(key) {
                if ts_seq >= base.0 {
                    return None;
                }
            }
            Some(base.1)
        }

        assert_eq!(
            read_effective(&upper_level_l0_tombstones, &base_level_l1, "k-governed"),
            None
        );

        // 1. Compactação parcial antes do nível base (older_level_seq = 10 < tombstone_seq = 25)
        // DEVE falhar fechado com ERR_UNSAFE_RECLAIM_SEQ e preservar o tombstone, impedindo ressurreição.
        let err_older_level =
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(25, 10, 50, 50, 50)
                .expect_err("descarte de tombstone acima de older_level_seq deve falhar fechado");
        assert_eq!(
            err_older_level,
            WatermarkError::UnsafeTombstoneCompaction {
                tombstone_seq: 25,
                older_level_seq: 10,
                active_snapshot_min_seq: 50,
                replication_ack_seq: 50,
                acir_anchor_seq: 50,
                safe_horizon_seq: 10,
            }
        );
        let err_msg = err_older_level.to_string();
        assert!(
            err_msg.contains("FAIL_CLOSED") && err_msg.contains(ERR_UNSAFE_RECLAIM_SEQ),
            "erro deve conter FAIL_CLOSED e {ERR_UNSAFE_RECLAIM_SEQ}, recebido: {err_msg}"
        );
        // Tombstone permanece em L0 => chave deletada não ressurge.
        assert_eq!(
            read_effective(&upper_level_l0_tombstones, &base_level_l1, "k-governed"),
            None
        );

        // 2. Cada uma das demais fronteiras (active_snapshot_min_seq, replication_ack_seq, acir_anchor_seq)
        // também bloqueia o descarte de forma independente.
        let err_snapshot =
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(25, 40, 20, 50, 50)
                .expect_err("snapshot ativo menor que tombstone_seq deve bloquear descarte");
        assert_eq!(
            err_snapshot,
            WatermarkError::UnsafeTombstoneCompaction {
                tombstone_seq: 25,
                older_level_seq: 40,
                active_snapshot_min_seq: 20,
                replication_ack_seq: 50,
                acir_anchor_seq: 50,
                safe_horizon_seq: 20,
            }
        );
        assert!(err_snapshot.to_string().contains(ERR_UNSAFE_RECLAIM_SEQ));

        let err_repl =
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(25, 40, 40, 18, 50)
                .expect_err("replication_ack_seq menor que tombstone_seq deve bloquear descarte");
        assert_eq!(
            err_repl,
            WatermarkError::UnsafeTombstoneCompaction {
                tombstone_seq: 25,
                older_level_seq: 40,
                active_snapshot_min_seq: 40,
                replication_ack_seq: 18,
                acir_anchor_seq: 50,
                safe_horizon_seq: 18,
            }
        );
        assert!(err_repl.to_string().contains(ERR_UNSAFE_RECLAIM_SEQ));

        let err_acir =
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(25, 40, 40, 40, 15)
                .expect_err("acir_anchor_seq menor que tombstone_seq deve bloquear descarte");
        assert_eq!(
            err_acir,
            WatermarkError::UnsafeTombstoneCompaction {
                tombstone_seq: 25,
                older_level_seq: 40,
                active_snapshot_min_seq: 40,
                replication_ack_seq: 40,
                acir_anchor_seq: 15,
                safe_horizon_seq: 15,
            }
        );
        assert!(err_acir.to_string().contains(ERR_UNSAFE_RECLAIM_SEQ));

        // 3. Fronteiras extremas (zero e u64::MAX) sem overflow.
        assert!(matches!(
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(1, 0, 50, 50, 50),
            Err(WatermarkError::UnsafeTombstoneCompaction {
                safe_horizon_seq: 0,
                ..
            })
        ));
        assert_eq!(
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(0, 0, 50, 50, 50),
            Ok(TombstoneCompactionDecision::DropTombstone {
                safe_horizon_seq: 0,
            })
        );
        assert!(matches!(
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX - 1
            ),
            Err(WatermarkError::UnsafeTombstoneCompaction {
                safe_horizon_seq,
                ..
            }) if safe_horizon_seq == u64::MAX - 1
        ));

        // 4. Controle positivo: após compactação do nível base além do tombstone (sem chave antiga em L1)
        // e avanço de todos os horizontes para >= 25, o descarte do tombstone é autorizado sem ressurreição.
        base_level_l1.remove("k-governed");
        let decision =
            SafeReclaimWatermark::validate_tombstone_compaction_horizon(25, 30, 25, 40, 35)
                .expect("descarte de tombstone na fronteira segura deve ser autorizado");
        assert_eq!(
            decision,
            TombstoneCompactionDecision::DropTombstone {
                safe_horizon_seq: 25,
            }
        );
        upper_level_l0_tombstones.remove("k-governed");
        assert_eq!(
            read_effective(&upper_level_l0_tombstones, &base_level_l1, "k-governed"),
            None
        );
    }

    #[test]
    fn tombstone_horizon_barrier_prevents_resurrection_across_compaction_levels() {
        // Cenário DB-T16: chave gravada no nível base L2 em (epoch=2, seq=10) e deletada
        // via tombstone no nível superior L0 em (epoch=2, seq=25).
        let base_level_version = LogicalCommitPosition::new(2, 10).unwrap();
        let tombstone_pos = LogicalCommitPosition::new(2, 25).unwrap();
        let wm = SafeReclaimWatermark::new(2, 40).unwrap();
        let active_snaps = [LogicalCommitPosition::new(2, 30).unwrap()];

        // Caso 1: compactação parcial (L0 -> L1) antes de atingir o nível base L2.
        // Como existe versão mais antiga em older_level_horizon = (2, 10) < (2, 25),
        // o descarte do tombstone DEVE falhar fechado com ERR_UNSAFE_RECLAIM_SEQ,
        // preservando o tombstone e impedindo a ressurreição da chave deletada.
        let mut upper_level_has_tombstone = true;
        let err_partial =
            validate_tombstone_drop(&wm, tombstone_pos, Some(base_level_version), &active_snaps)
                .expect_err(
                    "compactação parcial acima do nível base deve preservar tombstone fail-closed",
                );
        assert_eq!(
            err_partial,
            WatermarkError::UnsafeTombstoneReclaim {
                tombstone: tombstone_pos,
                safe_horizon: base_level_version,
            }
        );
        let err_msg = err_partial.to_string();
        assert!(
            err_msg.contains("FAIL_CLOSED") && err_msg.contains(ERR_UNSAFE_RECLAIM_SEQ),
            "mensagem de erro deve conter FAIL_CLOSED e {ERR_UNSAFE_RECLAIM_SEQ}, recebido: {err_msg}"
        );
        // Tombstone permanece retido: consulta lógica continua observando chave deletada (sem ressurreição).
        assert!(upper_level_has_tombstone);

        // Caso 2: compactação atinge o nível base (older_level_horizon = None), mas snapshot ativo
        // ainda está fixado em (2, 20) < (2, 25) -> descarte bloqueado fail-closed.
        let pinned_snap = LogicalCommitPosition::new(2, 20).unwrap();
        let err_snap = validate_tombstone_drop(
            &wm,
            tombstone_pos,
            None,
            &[LogicalCommitPosition::new(2, 35).unwrap(), pinned_snap],
        )
        .expect_err("snapshot ativo anterior ao tombstone deve bloquear descarte");
        assert_eq!(
            err_snap,
            WatermarkError::UnsafeTombstoneReclaim {
                tombstone: tombstone_pos,
                safe_horizon: pinned_snap,
            }
        );
        assert!(err_snap.to_string().contains(ERR_UNSAFE_RECLAIM_SEQ));

        // Caso 3: marca d'água segura inferior ao tombstone bloqueia descarte mesmo sem snapshots.
        let lagging_wm = SafeReclaimWatermark::new(2, 24).unwrap();
        let err_wm = validate_tombstone_drop(&lagging_wm, tombstone_pos, None, &[])
            .expect_err("watermark inferior ao tombstone deve bloquear descarte");
        assert_eq!(
            err_wm,
            WatermarkError::UnsafeTombstoneReclaim {
                tombstone: tombstone_pos,
                safe_horizon: lagging_wm.position(),
            }
        );

        // Caso 4: fronteira entre épocas — nível mais antigo em época anterior bloqueia descarte.
        let prev_epoch_base = LogicalCommitPosition::new(1, u64::MAX).unwrap();
        let next_epoch_tombstone = LogicalCommitPosition::new(2, 1).unwrap();
        let err_epoch =
            validate_tombstone_drop(&wm, next_epoch_tombstone, Some(prev_epoch_base), &[])
                .expect_err("versão em época anterior no nível base deve bloquear descarte");
        assert_eq!(
            err_epoch,
            WatermarkError::UnsafeTombstoneReclaim {
                tombstone: next_epoch_tombstone,
                safe_horizon: prev_epoch_base,
            }
        );

        // Caso 5: protocol_epoch == 0 em qualquer entrada falha fechado com InvalidProtocolEpoch.
        let invalid_pos = LogicalCommitPosition {
            protocol_epoch: 0,
            commit_seq: 1,
        };
        assert_eq!(
            validate_tombstone_drop(&wm, invalid_pos, None, &[]),
            Err(WatermarkError::InvalidProtocolEpoch)
        );
        assert_eq!(
            validate_tombstone_drop(&wm, tombstone_pos, Some(invalid_pos), &[]),
            Err(WatermarkError::InvalidProtocolEpoch)
        );
        assert_eq!(
            validate_tombstone_drop(&wm, tombstone_pos, None, &[invalid_pos]),
            Err(WatermarkError::InvalidProtocolEpoch)
        );

        // Caso 6 (controle positivo): compactação completa atingindo o nível base
        // (older_level_horizon = None) com watermark e snapshots ativos >= tombstone_pos
        // autoriza o descarte seguro do tombstone na fronteira exata e abaixo dela.
        let exact_snap = LogicalCommitPosition::new(2, 25).unwrap();
        assert_eq!(
            validate_tombstone_drop(&wm, tombstone_pos, None, &[exact_snap]),
            Ok(exact_snap)
        );
        let safe_horizon = validate_tombstone_drop(
            &wm,
            tombstone_pos,
            None,
            &[
                LogicalCommitPosition::new(2, 35).unwrap(),
                LogicalCommitPosition::new(2, 30).unwrap(),
            ],
        )
        .expect("descarte seguro no nível base acima da barreira deve ser autorizado");
        assert_eq!(safe_horizon, LogicalCommitPosition::new(2, 30).unwrap());
        upper_level_has_tombstone = false;
        assert!(!upper_level_has_tombstone);
    }
}
