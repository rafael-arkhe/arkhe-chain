use arkhe_governance_journal::{
    GovernanceReplayJournal, ReplayJournalError, SlhDsaContingencyEntry,
    SlhDsaContingencyTrustPolicy, SlhDsaEmergencyRotationParams,
};
use std::path::Path;
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ReplayError {
    #[error("ataque de repetição detectado: event_id já verificado ({0})")]
    DuplicateEventId(String),
    #[error("ataque de repetição detectado: final_accumulator_hash já registrado ({0})")]
    DuplicateAccumulatorCheckpoint(String),
    #[error("ataque de repetição detectado: proposta já consumida para chain_id='{chain_id}', proposal_id='{proposal_id}'")]
    DuplicateProposal {
        chain_id: String,
        proposal_id: String,
    },
    #[error("ataque de repetição detectado: envelope_hash já consumido ({0})")]
    DuplicateEnvelopeHash(String),
    #[error(
        "marca d'água temporal não monotônica para publicador {publisher}: created_at ({created_at}) <= watermark ({watermark})"
    )]
    StaleTimestampWatermark {
        publisher: String,
        created_at: u64,
        watermark: u64,
    },
    #[error("ataque de repetição detectado: época de rotação SLH-DSA já consumida para chain_id='{chain_id}', rotation_epoch={rotation_epoch}")]
    DuplicateSlhDsaRotationEpoch {
        chain_id: String,
        rotation_epoch: u64,
    },
    #[error(
        "época de rotação SLH-DSA não monotônica para chain_id='{chain_id}': rotation_epoch ({rotation_epoch}) <= max_recorded_epoch ({max_recorded_epoch})"
    )]
    NonMonotonicRotationEpoch {
        chain_id: String,
        rotation_epoch: u64,
        max_recorded_epoch: u64,
    },
    #[error("signatário ou raiz de quórum SLH-DSA não confiável (fail-closed): {0}")]
    UntrustedSlhDsaSigner(String),
    #[error("payload de contingência SLH-DSA sem vínculo criptográfico canônico: {0}")]
    UnboundSlhDsaPayload(String),
    #[error("envelope de contingência SLH-DSA-SHA2-128s inválido: {0}")]
    InvalidSlhDsaEnvelope(String),
    #[error("campo obrigatório inválido ou vazio no diário de repetição: {0}")]
    InvalidInput(&'static str),
    #[error("falha de persistência do cache de repetição: {0}")]
    Persistence(String),
}

impl From<ReplayJournalError> for ReplayError {
    fn from(err: ReplayJournalError) -> Self {
        match err {
            ReplayJournalError::DuplicateEventId(id) => Self::DuplicateEventId(id),
            ReplayJournalError::DuplicateAccumulatorCheckpoint(acc) => {
                Self::DuplicateAccumulatorCheckpoint(acc)
            }
            ReplayJournalError::DuplicateProposal {
                chain_id,
                proposal_id,
            } => Self::DuplicateProposal {
                chain_id,
                proposal_id,
            },
            ReplayJournalError::DuplicateEnvelopeHash(hash) => Self::DuplicateEnvelopeHash(hash),
            ReplayJournalError::StaleTimestampWatermark {
                publisher,
                created_at,
                watermark,
            } => Self::StaleTimestampWatermark {
                publisher,
                created_at,
                watermark,
            },
            ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id,
                rotation_epoch,
            } => Self::DuplicateSlhDsaRotationEpoch {
                chain_id,
                rotation_epoch,
            },
            ReplayJournalError::NonMonotonicRotationEpoch {
                chain_id,
                rotation_epoch,
                max_recorded_epoch,
            } => Self::NonMonotonicRotationEpoch {
                chain_id,
                rotation_epoch,
                max_recorded_epoch,
            },
            ReplayJournalError::UntrustedSlhDsaSigner(msg) => Self::UntrustedSlhDsaSigner(msg),
            ReplayJournalError::UnboundSlhDsaPayload(msg) => Self::UnboundSlhDsaPayload(msg),
            ReplayJournalError::DuplicateConstitutionalEvidence(digest) => Self::Persistence(
                format!("INV-ARKHE-07 violado: replay de evidência constitucional ({digest})"),
            ),
            ReplayJournalError::InvalidSlhDsaEnvelope(msg) => Self::InvalidSlhDsaEnvelope(msg),
            ReplayJournalError::InvalidInput(field) => Self::InvalidInput(field),
            ReplayJournalError::Persistence(msg) => Self::Persistence(msg),
        }
    }
}

/// Armazenamento persistente de proteção contra repetição apoiado pelo diário
/// transacional SQLite WAL (`arkhe-governance-journal`), seguro contra falhas e
/// acesso concorrente multi-processo.
pub struct PersistentReplayStore {
    journal: GovernanceReplayJournal,
}

impl PersistentReplayStore {
    /// Abre (ou cria) o diário SQLite WAL em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayError> {
        let journal = GovernanceReplayJournal::open(path)?;
        Ok(Self { journal })
    }

    /// Cria um armazenamento SQLite em memória (útil para testes efêmeros).
    pub fn in_memory() -> Result<Self, ReplayError> {
        let journal = GovernanceReplayJournal::in_memory()?;
        Ok(Self { journal })
    }

    /// Verifica a prontidão operacional do banco SQLite WAL.
    pub fn health_check(&self) -> Result<(), ReplayError> {
        self.journal.health_check()?;
        Ok(())
    }

    pub fn verified_event_count(&self) -> usize {
        self.journal.verified_event_count().unwrap_or(0)
    }

    pub fn has_event_id(&self, event_id: &str) -> bool {
        self.journal.has_event_id(event_id).unwrap_or(false)
    }

    pub fn has_accumulator_hash(&self, final_accumulator_hash: &str) -> bool {
        self.journal
            .has_accumulator_hash(final_accumulator_hash)
            .unwrap_or(false)
    }

    pub fn publisher_watermark(&self, publisher_pubkey: &str) -> Option<u64> {
        self.journal
            .publisher_watermark(publisher_pubkey)
            .ok()
            .flatten()
    }

    /// Verifica e persiste atomicamente os invariantes de repetição de um evento RSI
    /// do gateway (`event_id`, `final_accumulator_hash`, `(chain_id, proposal_id)`,
    /// `envelope_hash` opcional e monotonicidade estrita de `created_at`).
    #[allow(clippy::too_many_arguments)]
    pub fn check_and_record_gateway_event(
        &mut self,
        event_id: &str,
        final_accumulator_hash: &str,
        publisher_pubkey: &str,
        created_at: u64,
        chain_id: &str,
        proposal_id: &str,
        envelope_hash: Option<&str>,
        recorded_at: u64,
    ) -> Result<(), ReplayError> {
        self.journal.record_gateway_rsi_event(
            event_id,
            final_accumulator_hash,
            publisher_pubkey,
            created_at,
            chain_id,
            proposal_id,
            envelope_hash,
            recorded_at,
        )?;
        Ok(())
    }

    /// Alias compatível para registros sem envelope explícito.
    pub fn check_and_record(
        &mut self,
        event_id: &str,
        final_accumulator_hash: &str,
        publisher_pubkey: &str,
        created_at: u64,
    ) -> Result<(), ReplayError> {
        self.check_and_record_gateway_event(
            event_id,
            final_accumulator_hash,
            publisher_pubkey,
            created_at,
            "l4-governance-gateway",
            event_id,
            None,
            created_at,
        )
    }

    /// Registra atomicamente `(chain_id, proposal_id, envelope_hash)` no diário
    /// compartilhado de permissões de execução.
    pub fn record_execution_permit(
        &mut self,
        chain_id: &str,
        proposal_id: &str,
        envelope_hash: &str,
        epoch: u64,
        recorded_at: u64,
        issuer: &str,
    ) -> Result<(), ReplayError> {
        self.journal.record_execution_permit(
            chain_id,
            proposal_id,
            envelope_hash,
            epoch,
            recorded_at,
            issuer,
        )?;
        Ok(())
    }

    /// Verifica off-chain (FIPS 205) e persiste atomicamente um envelope de contingência
    /// `SLH-DSA-SHA2-128s` no diário SQLite WAL com proteção anti-replay por
    /// `envelope_hash` e `(chain_id, rotation_epoch)`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_record_slh_dsa_contingency_envelope(
        &mut self,
        chain_id: &str,
        rotation_epoch: u64,
        payload: &[u8],
        public_key: &[u8],
        signature: &[u8],
        fips205_context: &[u8],
        quorum_root_commitment: [u8; 32],
        recorded_at: u64,
    ) -> Result<SlhDsaContingencyEntry, ReplayError> {
        let entry = self
            .journal
            .verify_and_record_slh_dsa_contingency_envelope(
                chain_id,
                rotation_epoch,
                payload,
                public_key,
                signature,
                fips205_context,
                quorum_root_commitment,
                recorded_at,
            )?;
        Ok(entry)
    }

    /// Registra atomicamente uma rotação emergencial constitucional SLH-DSA (I-WG-06)
    /// impondo unicidade por `envelope_hash` e `(chain_id, rotation_epoch)`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_slh_dsa_emergency_rotation(
        &mut self,
        chain_id: &str,
        rotation_epoch: u64,
        envelope_hash: &str,
        slh_dsa_quorum_root: &str,
        new_validator_set_hash: &str,
        recorded_at: u64,
        issuer: &str,
    ) -> Result<(), ReplayError> {
        self.journal.record_slh_dsa_emergency_rotation(
            chain_id,
            rotation_epoch,
            envelope_hash,
            slh_dsa_quorum_root,
            new_validator_set_hash,
            recorded_at,
            issuer,
        )?;
        Ok(())
    }

    /// Verifica off-chain (FIPS 205), valida política de confiança/payload canônico/monotonicidade
    /// e persiste atomicamente o envelope de contingência e eventual rotação emergencial sob
    /// uma única transação SQLite `BEGIN IMMEDIATE`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_record_slh_dsa_contingency_atomic(
        &mut self,
        chain_id: &str,
        rotation_epoch: u64,
        payload: &[u8],
        public_key: &[u8],
        signature: &[u8],
        fips205_context: &[u8],
        quorum_root_commitment: [u8; 32],
        recorded_at: u64,
        trust_policy: &SlhDsaContingencyTrustPolicy,
        emergency_rotation: Option<&SlhDsaEmergencyRotationParams>,
    ) -> Result<(SlhDsaContingencyEntry, bool), ReplayError> {
        let outcome = self.journal.verify_and_record_slh_dsa_contingency_atomic(
            chain_id,
            rotation_epoch,
            payload,
            public_key,
            signature,
            fips205_context,
            quorum_root_commitment,
            recorded_at,
            trust_policy,
            emergency_rotation,
        )?;
        Ok(outcome)
    }

    pub fn slh_dsa_contingency_count(&self) -> usize {
        self.journal.slh_dsa_contingency_count().unwrap_or(0)
    }

    pub fn slh_dsa_emergency_rotation_count(&self) -> usize {
        self.journal.slh_dsa_emergency_rotation_count().unwrap_or(0)
    }
}
