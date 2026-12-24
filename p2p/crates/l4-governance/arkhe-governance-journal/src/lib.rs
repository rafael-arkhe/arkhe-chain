//! Diário transacional SQLite WAL compartilhado por `governance-sidecar` e
//! `l4-governance-gateway` para bloqueio atômico de ataques de repetição.
//!
//! Mantém a persistência SQLite fora do crate puro `arkhe-openclaw`, aplicando
//! restrições `UNIQUE(chain_id, proposal_id)` e `UNIQUE(envelope_hash)` sob
//! `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL` e transações
//! `BEGIN IMMEDIATE`.

use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

const BUSY_TIMEOUT_MS: u64 = 5_000;

/// Separador de domínio canônico para payloads assinados no caminho de contingência
/// `SLH-DSA-SHA2-128s` (FIPS 205, Invariante I-WG-06).
pub const SLH_DSA_CONTINGENCY_PAYLOAD_DOMAIN: &str = "ARKHE:L4:SLH_DSA_CONTINGENCY_PAYLOAD:v1";

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ReplayJournalError {
    #[error("ataque de repetição detectado: proposta já consumida para chain_id='{chain_id}', proposal_id='{proposal_id}'")]
    DuplicateProposal {
        chain_id: String,
        proposal_id: String,
    },
    #[error("ataque de repetição detectado: envelope_hash já consumido ({0})")]
    DuplicateEnvelopeHash(String),
    #[error("ataque de repetição detectado: event_id já verificado ({0})")]
    DuplicateEventId(String),
    #[error("ataque de repetição detectado: final_accumulator_hash já registrado ({0})")]
    DuplicateAccumulatorCheckpoint(String),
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
    #[error("INV-ARKHE-07 violado: replay de evidência constitucional ({0})")]
    DuplicateConstitutionalEvidence(String),
    #[error("envelope de contingência SLH-DSA-SHA2-128s inválido: {0}")]
    InvalidSlhDsaEnvelope(String),
    #[error("campo obrigatório inválido ou vazio no diário de repetição: {0}")]
    InvalidInput(&'static str),
    #[error("falha de persistência no diário SQLite WAL: {0}")]
    Persistence(String),
}

/// Registro persistido de emissão de permissão/lease de governança.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayJournalEntry {
    pub chain_id: String,
    pub proposal_id: String,
    pub envelope_hash: String,
    pub epoch: u64,
    pub recorded_at: u64,
    pub issuer: String,
}

/// Registro persistido de rotação emergencial constitucional via quórum SLH-DSA (I-WG-06).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsaEmergencyRotationEntry {
    pub chain_id: String,
    pub rotation_epoch: u64,
    pub envelope_hash: String,
    pub slh_dsa_quorum_root: String,
    pub new_validator_set_hash: String,
    pub recorded_at: u64,
    pub issuer: String,
}

/// Registro persistido de envelope de contingência constitucional `SLH-DSA-SHA2-128s`
/// (Invariante I-WG-06, Fase 1: verificação off-chain + compromisso on-chain).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsaContingencyEntry {
    pub chain_id: String,
    pub rotation_epoch: u64,
    pub envelope_hash: String,
    pub quorum_root_commitment: String,
    pub signer_pubkey_hex: String,
    pub fips205_context: String,
    pub recorded_at: u64,
}

/// Política explícita e fail-closed de confiança para signatários e raízes de quórum
/// `SLH-DSA-SHA2-128s` no caminho de contingência L4 (I-WG-06).
///
/// Quando o conjunto de chaves confiáveis está vazio, qualquer submissão é rejeitada
/// por padrão com [`ReplayJournalError::UntrustedSlhDsaSigner`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsaContingencyTrustPolicy {
    /// Chaves públicas `SLH-DSA-SHA2-128s` autorizadas (hexadecimal minúsculo).
    pub trusted_signer_pubkeys_hex: Vec<String>,
    /// Compromissos de raiz de quórum `SLH-DSA` autorizados (hexadecimal de 32 bytes).
    /// Quando não vazio, `quorum_root_commitment` também deve pertencer a este conjunto.
    pub trusted_quorum_roots_hex: Vec<String>,
}

impl SlhDsaContingencyTrustPolicy {
    /// Cria uma política vazia (fail-closed) que rejeita todos os signatários.
    pub fn fail_closed() -> Self {
        Self::default()
    }

    /// Cria uma política com conjunto explícito de chaves públicas `SLH-DSA-SHA2-128s` confiáveis.
    pub fn with_trusted_signers(pubkeys_hex: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            trusted_signer_pubkeys_hex: pubkeys_hex
                .into_iter()
                .map(|s| s.into().trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            trusted_quorum_roots_hex: Vec::new(),
        }
    }

    /// Cria uma política vinculando explicitamente chaves públicas e raízes de quórum confiáveis.
    pub fn with_trusted_signers_and_roots(
        pubkeys_hex: impl IntoIterator<Item = impl Into<String>>,
        quorum_roots_hex: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            trusted_signer_pubkeys_hex: pubkeys_hex
                .into_iter()
                .map(|s| s.into().trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            trusted_quorum_roots_hex: quorum_roots_hex
                .into_iter()
                .map(|s| s.into().trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }

    /// Indica se a política está vazia (modo fail-closed ativo).
    pub fn is_empty(&self) -> bool {
        self.trusted_signer_pubkeys_hex
            .iter()
            .all(|s| s.trim().is_empty())
    }

    /// Valida em modo fail-closed se `public_key` (e opcionalmente `quorum_root_commitment`)
    /// estão explicitamente autorizados pela política de confiança `SLH-DSA-SHA2-128s`.
    pub fn verify_signer(
        &self,
        public_key: &[u8],
        quorum_root_commitment: &[u8; 32],
    ) -> Result<(), ReplayJournalError> {
        if self.is_empty() {
            return Err(ReplayJournalError::UntrustedSlhDsaSigner(
                "política SLH-DSA vazia (fail-closed): nenhuma chave pública confiável configurada"
                    .to_string(),
            ));
        }

        let pk_hex = hex::encode(public_key);
        let pk_trusted = self
            .trusted_signer_pubkeys_hex
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(&pk_hex));
        if !pk_trusted {
            return Err(ReplayJournalError::UntrustedSlhDsaSigner(format!(
                "chave pública SLH-DSA não autorizada: {pk_hex}"
            )));
        }

        let has_trusted_roots = self
            .trusted_quorum_roots_hex
            .iter()
            .any(|r| !r.trim().is_empty());
        if has_trusted_roots {
            let root_hex = hex::encode(quorum_root_commitment);
            let root_trusted = self
                .trusted_quorum_roots_hex
                .iter()
                .any(|r| r.trim().eq_ignore_ascii_case(&root_hex));
            if !root_trusted {
                return Err(ReplayJournalError::UntrustedSlhDsaSigner(format!(
                    "quorum_root_commitment não autorizado pela política SLH-DSA: {root_hex}"
                )));
            }
        }

        Ok(())
    }
}

/// Payload canônico com separação de domínio (`ARKHE:L4:SLH_DSA_CONTINGENCY_PAYLOAD:v1`)
/// que vincula criptograficamente `(chain_id, rotation_epoch, quorum_root_commitment, new_validator_set_hash)`
/// ao conteúdo assinado pela chave `SLH-DSA-SHA2-128s`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsaContingencyCanonicalPayload {
    pub chain_id: String,
    pub rotation_epoch: u64,
    pub quorum_root_commitment: [u8; 32],
    pub new_validator_set_hash: Option<String>,
}

impl SlhDsaContingencyCanonicalPayload {
    /// Serializa o payload de forma determinística e sem ambiguidade, prefixado por
    /// [`SLH_DSA_CONTINGENCY_PAYLOAD_DOMAIN`] com campos de tamanho variável delimitados por comprimento `u32` LE.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ReplayJournalError> {
        let chain_id = self.chain_id.trim();
        if chain_id.is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if self.rotation_epoch == 0 {
            return Err(ReplayJournalError::InvalidInput("rotation_epoch"));
        }
        if self.quorum_root_commitment == [0u8; 32] {
            return Err(ReplayJournalError::InvalidInput("quorum_root_commitment"));
        }
        let chain_id_len = u32::try_from(chain_id.len())
            .map_err(|_| ReplayJournalError::InvalidInput("chain_id"))?;

        let mut out = Vec::with_capacity(
            SLH_DSA_CONTINGENCY_PAYLOAD_DOMAIN.len() + 4 + chain_id.len() + 8 + 32 + 69,
        );
        out.extend_from_slice(SLH_DSA_CONTINGENCY_PAYLOAD_DOMAIN.as_bytes());
        out.extend_from_slice(&chain_id_len.to_le_bytes());
        out.extend_from_slice(chain_id.as_bytes());
        out.extend_from_slice(&self.rotation_epoch.to_le_bytes());
        out.extend_from_slice(&self.quorum_root_commitment);

        match self.new_validator_set_hash.as_deref() {
            None => out.push(0u8),
            Some(raw_hash) => {
                let hash = raw_hash.trim();
                if hash.is_empty() {
                    return Err(ReplayJournalError::InvalidInput("new_validator_set_hash"));
                }
                let hash_len = u32::try_from(hash.len())
                    .map_err(|_| ReplayJournalError::InvalidInput("new_validator_set_hash"))?;
                out.push(1u8);
                out.extend_from_slice(&hash_len.to_le_bytes());
                out.extend_from_slice(hash.as_bytes());
            }
        }
        Ok(out)
    }

    /// Verifica em modo fail-closed que os bytes assinados correspondem exatamente ao payload
    /// canônico vinculado a `(chain_id, rotation_epoch, quorum_root_commitment, new_validator_set_hash)`.
    pub fn verify_payload_binding(&self, payload: &[u8]) -> Result<(), ReplayJournalError> {
        let expected = self.to_canonical_bytes()?;
        if payload != expected.as_slice() {
            return Err(ReplayJournalError::UnboundSlhDsaPayload(
                "payload assinado não corresponde ao payload canônico vinculado a (chain_id, rotation_epoch, quorum_root_commitment, new_validator_set_hash)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Parâmetros opcionais de rotação emergencial persistidos atomicamente junto ao envelope
/// de contingência `SLH-DSA-SHA2-128s` na mesma transação `BEGIN IMMEDIATE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsaEmergencyRotationParams {
    pub new_validator_set_hash: String,
    pub issuer: String,
}

/// Envelope de contingência `SLH-DSA-SHA2-128s` já validado off-chain (política de confiança
/// fail-closed, vínculo canônico do payload e assinatura FIPS 205), pronto para persistência
/// atômica em transação SQLite WAL `BEGIN IMMEDIATE` sem executar criptografia no ator escritor.
///
/// Os campos internos são privados para impedir construção fora de
/// [`verify_slh_dsa_contingency_envelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSlhDsaContingencyEnvelope {
    entry: SlhDsaContingencyEntry,
    emergency_rotation: Option<SlhDsaEmergencyRotationParams>,
}

impl VerifiedSlhDsaContingencyEnvelope {
    /// Retorna a entrada de contingência validada pronta para registro no diário WAL.
    pub fn entry(&self) -> &SlhDsaContingencyEntry {
        &self.entry
    }

    /// Retorna os parâmetros opcionais de rotação emergencial já validados.
    pub fn emergency_rotation(&self) -> Option<&SlhDsaEmergencyRotationParams> {
        self.emergency_rotation.as_ref()
    }
}

/// Valida off-chain (fora de qualquer transação SQLite) a política de confiança
/// `SLH-DSA-SHA2-128s` (fail-closed), o vínculo criptográfico canônico do payload
/// (`ARKHE:L4:SLH_DSA_CONTINGENCY_PAYLOAD:v1`) e a assinatura estrita FIPS 205, retornando um
/// [`VerifiedSlhDsaContingencyEnvelope`] pronto para persistência atômica via
/// [`GovernanceReplayJournal::record_verified_slh_dsa_contingency_atomic`].
#[allow(clippy::too_many_arguments)]
pub fn verify_slh_dsa_contingency_envelope(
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
) -> Result<VerifiedSlhDsaContingencyEnvelope, ReplayJournalError> {
    let chain_id = chain_id.trim();
    if chain_id.is_empty() {
        return Err(ReplayJournalError::InvalidInput("chain_id"));
    }
    if rotation_epoch == 0 {
        return Err(ReplayJournalError::InvalidInput("rotation_epoch"));
    }
    if quorum_root_commitment == [0u8; 32] {
        return Err(ReplayJournalError::InvalidInput("quorum_root_commitment"));
    }
    let context_str = std::str::from_utf8(fips205_context)
        .map_err(|_| ReplayJournalError::InvalidInput("fips205_context"))?;
    if context_str.trim().is_empty() || fips205_context.len() > 255 {
        return Err(ReplayJournalError::InvalidInput("fips205_context"));
    }

    let validated_rotation = if let Some(rot) = emergency_rotation {
        let valset_hash = rot.new_validator_set_hash.trim();
        if valset_hash.is_empty() {
            return Err(ReplayJournalError::InvalidInput("new_validator_set_hash"));
        }
        let issuer = rot.issuer.trim();
        if issuer.is_empty() {
            return Err(ReplayJournalError::InvalidInput("issuer"));
        }
        Some(SlhDsaEmergencyRotationParams {
            new_validator_set_hash: valset_hash.to_string(),
            issuer: issuer.to_string(),
        })
    } else {
        None
    };

    // 1. Política explícita e fail-closed de signatários/raízes confiáveis SLH-DSA.
    trust_policy.verify_signer(public_key, &quorum_root_commitment)?;

    // 2. Vínculo criptográfico canônico de (chain_id, rotation_epoch, quorum_root_commitment, new_validator_set_hash).
    let canonical_payload = SlhDsaContingencyCanonicalPayload {
        chain_id: chain_id.to_string(),
        rotation_epoch,
        quorum_root_commitment,
        new_validator_set_hash: validated_rotation
            .as_ref()
            .map(|rot| rot.new_validator_set_hash.clone()),
    };
    canonical_payload.verify_payload_binding(payload)?;

    // 3. Verificação estrita FIPS 205 SLH-DSA-SHA2-128s sobre o payload canônico.
    arkhe_crypto::verify_slh_dsa_128s_strict(public_key, payload, signature, fips205_context)
        .map_err(|e| ReplayJournalError::InvalidSlhDsaEnvelope(e.to_string()))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ARKHE:L4:SLH_DSA_CONTINGENCY_ENVELOPE:v1");
    hasher.update(chain_id.as_bytes());
    hasher.update(&rotation_epoch.to_le_bytes());
    hasher.update(&quorum_root_commitment);
    hasher.update(public_key);
    hasher.update(fips205_context);
    hasher.update(payload);
    hasher.update(signature);
    let envelope_hash = hex::encode(hasher.finalize().as_bytes());

    let entry = SlhDsaContingencyEntry {
        chain_id: chain_id.to_string(),
        rotation_epoch,
        envelope_hash,
        quorum_root_commitment: hex::encode(quorum_root_commitment),
        signer_pubkey_hex: hex::encode(public_key),
        fips205_context: context_str.to_string(),
        recorded_at,
    };

    Ok(VerifiedSlhDsaContingencyEnvelope {
        entry,
        emergency_rotation: validated_rotation,
    })
}

/// Diário transacional SQLite WAL de proteção contra repetição compartilhado
/// entre múltiplos processos (`governance-sidecar` e `l4-governance-gateway`).
pub struct GovernanceReplayJournal {
    path: Option<PathBuf>,
    conn: Connection,
}

impl GovernanceReplayJournal {
    /// Abre (ou cria) o diário SQLite WAL em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayJournalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path))
    }

    /// Cria um diário SQLite em memória (útil para testes unitários efêmeros).
    pub fn in_memory() -> Result<Self, ReplayJournalError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None)
    }

    fn configure_and_init(
        conn: Connection,
        path: Option<PathBuf>,
    ) -> Result<Self, ReplayJournalError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        // Em bancos em memória, journal_mode=WAL retorna "memory", o que é esperado.
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            ",
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS governance_replay_journal (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chain_id TEXT NOT NULL,
                proposal_id TEXT NOT NULL,
                envelope_hash TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                recorded_at INTEGER NOT NULL,
                issuer TEXT NOT NULL,
                UNIQUE(chain_id, proposal_id),
                UNIQUE(envelope_hash)
            );

            CREATE TABLE IF NOT EXISTS gateway_rsi_events (
                event_id TEXT PRIMARY KEY,
                final_accumulator_hash TEXT NOT NULL UNIQUE,
                publisher_pubkey TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                chain_id TEXT NOT NULL,
                proposal_id TEXT NOT NULL,
                envelope_hash TEXT,
                recorded_at INTEGER NOT NULL,
                UNIQUE(chain_id, proposal_id),
                UNIQUE(envelope_hash)
            );

            CREATE TABLE IF NOT EXISTS gateway_publisher_watermarks (
                publisher_pubkey TEXT PRIMARY KEY,
                max_created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS slh_dsa_emergency_rotations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chain_id TEXT NOT NULL,
                rotation_epoch INTEGER NOT NULL,
                envelope_hash TEXT NOT NULL,
                slh_dsa_quorum_root TEXT NOT NULL,
                new_validator_set_hash TEXT NOT NULL,
                recorded_at INTEGER NOT NULL,
                issuer TEXT NOT NULL,
                UNIQUE(envelope_hash),
                UNIQUE(chain_id, rotation_epoch)
            );

            CREATE TABLE IF NOT EXISTS slh_dsa_contingency_journal (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chain_id TEXT NOT NULL,
                rotation_epoch INTEGER NOT NULL,
                envelope_hash TEXT NOT NULL,
                quorum_root_commitment TEXT NOT NULL,
                signer_pubkey_hex TEXT NOT NULL,
                fips205_context TEXT NOT NULL,
                recorded_at INTEGER NOT NULL,
                UNIQUE(chain_id, rotation_epoch),
                UNIQUE(envelope_hash)
            );

            CREATE TABLE IF NOT EXISTS constitutional_consumed_evidence (
                evidence_digest TEXT PRIMARY KEY,
                epoch INTEGER NOT NULL,
                recorded_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_constitutional_consumed_evidence_epoch
                ON constitutional_consumed_evidence (epoch);
            ",
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        Ok(Self { path, conn })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Executa uma verificação rápida de prontidão no banco SQLite.
    pub fn health_check(&self) -> Result<(), ReplayJournalError> {
        let _: i64 = self
            .conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    /// Registra atomicamente `(chain_id, proposal_id, envelope_hash)` antes da emissão
    /// de qualquer `GovernanceExecutionPermit` ou `GateDecisionLease`.
    ///
    /// Falha de forma determinística e atômica em caso de repetição concorrente ou pós-reinício.
    pub fn record_execution_permit(
        &mut self,
        chain_id: &str,
        proposal_id: &str,
        envelope_hash: &str,
        epoch: u64,
        recorded_at: u64,
        issuer: &str,
    ) -> Result<(), ReplayJournalError> {
        if chain_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if proposal_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("proposal_id"));
        }
        if envelope_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("envelope_hash"));
        }
        if issuer.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("issuer"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let existing_proposal: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE chain_id = ?1 AND proposal_id = ?2",
                params![chain_id, proposal_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if existing_proposal.is_some() {
            return Err(ReplayJournalError::DuplicateProposal {
                chain_id: chain_id.to_string(),
                proposal_id: proposal_id.to_string(),
            });
        }

        let existing_envelope: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if existing_envelope.is_some() {
            return Err(ReplayJournalError::DuplicateEnvelopeHash(
                envelope_hash.to_string(),
            ));
        }

        let insert_res = tx.execute(
            "INSERT INTO governance_replay_journal (chain_id, proposal_id, envelope_hash, epoch, recorded_at, issuer)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                chain_id,
                proposal_id,
                envelope_hash,
                epoch as i64,
                recorded_at as i64,
                issuer,
            ],
        );

        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                let detail = msg.unwrap_or_default();
                if detail.contains("envelope_hash") {
                    return Err(ReplayJournalError::DuplicateEnvelopeHash(
                        envelope_hash.to_string(),
                    ));
                }
                return Err(ReplayJournalError::DuplicateProposal {
                    chain_id: chain_id.to_string(),
                    proposal_id: proposal_id.to_string(),
                });
            }
            Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
        }

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    /// Verifica e persiste atomicamente um evento RSI do `l4-governance-gateway`,
    /// impondo unicidade em `event_id`, `final_accumulator_hash`, `(chain_id, proposal_id)`,
    /// `envelope_hash` opcional e monotonicidade estrita de `created_at` por publicador.
    #[allow(clippy::too_many_arguments)]
    pub fn record_gateway_rsi_event(
        &mut self,
        event_id: &str,
        final_accumulator_hash: &str,
        publisher_pubkey: &str,
        created_at: u64,
        chain_id: &str,
        proposal_id: &str,
        envelope_hash: Option<&str>,
        recorded_at: u64,
    ) -> Result<(), ReplayJournalError> {
        if event_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("event_id"));
        }
        if final_accumulator_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("final_accumulator_hash"));
        }
        if publisher_pubkey.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("publisher_pubkey"));
        }
        if chain_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if proposal_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("proposal_id"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let dup_event: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_event.is_some() {
            return Err(ReplayJournalError::DuplicateEventId(event_id.to_string()));
        }

        let dup_acc: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE final_accumulator_hash = ?1",
                params![final_accumulator_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_acc.is_some() {
            return Err(ReplayJournalError::DuplicateAccumulatorCheckpoint(
                final_accumulator_hash.to_string(),
            ));
        }

        let dup_prop: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE chain_id = ?1 AND proposal_id = ?2",
                params![chain_id, proposal_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_prop.is_some() {
            return Err(ReplayJournalError::DuplicateProposal {
                chain_id: chain_id.to_string(),
                proposal_id: proposal_id.to_string(),
            });
        }

        if let Some(env_hash) = envelope_hash {
            let dup_env: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM gateway_rsi_events WHERE envelope_hash = ?1",
                    params![env_hash],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
            if dup_env.is_some() {
                return Err(ReplayJournalError::DuplicateEnvelopeHash(
                    env_hash.to_string(),
                ));
            }
        }

        let existing_watermark: Option<i64> = tx
            .query_row(
                "SELECT max_created_at FROM gateway_publisher_watermarks WHERE publisher_pubkey = ?1",
                params![publisher_pubkey],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if let Some(wm) = existing_watermark {
            let wm_u64 = wm.max(0) as u64;
            if created_at <= wm_u64 {
                return Err(ReplayJournalError::StaleTimestampWatermark {
                    publisher: publisher_pubkey.to_string(),
                    created_at,
                    watermark: wm_u64,
                });
            }
        }

        tx.execute(
            "INSERT INTO gateway_rsi_events
             (event_id, final_accumulator_hash, publisher_pubkey, created_at, chain_id, proposal_id, envelope_hash, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event_id,
                final_accumulator_hash,
                publisher_pubkey,
                created_at as i64,
                chain_id,
                proposal_id,
                envelope_hash,
                recorded_at as i64,
            ],
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        tx.execute(
            "INSERT INTO gateway_publisher_watermarks (publisher_pubkey, max_created_at)
             VALUES (?1, ?2)
             ON CONFLICT(publisher_pubkey) DO UPDATE SET max_created_at = excluded.max_created_at",
            params![publisher_pubkey, created_at as i64],
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    pub fn has_proposal(
        &self,
        chain_id: &str,
        proposal_id: &str,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE chain_id = ?1 AND proposal_id = ?2",
                params![chain_id, proposal_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn has_envelope_hash(&self, envelope_hash: &str) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM governance_replay_journal WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn execution_permit_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM governance_replay_journal",
                [],
                |row| row.get(0),
            )
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }

    pub fn verified_event_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM gateway_rsi_events", [], |row| {
                row.get(0)
            })
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }

    pub fn has_event_id(&self, event_id: &str) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn has_accumulator_hash(
        &self,
        final_accumulator_hash: &str,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM gateway_rsi_events WHERE final_accumulator_hash = ?1",
                params![final_accumulator_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn publisher_watermark(
        &self,
        publisher_pubkey: &str,
    ) -> Result<Option<u64>, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT max_created_at FROM gateway_publisher_watermarks WHERE publisher_pubkey = ?1",
                params![publisher_pubkey],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.map(|v| v.max(0) as u64))
    }

    /// Registra atomicamente um evento de rotação emergencial constitucional SLH-DSA (I-WG-06),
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
    ) -> Result<(), ReplayJournalError> {
        if chain_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if rotation_epoch == 0 {
            return Err(ReplayJournalError::InvalidInput("rotation_epoch"));
        }
        if envelope_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("envelope_hash"));
        }
        if slh_dsa_quorum_root.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("slh_dsa_quorum_root"));
        }
        if new_validator_set_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("new_validator_set_hash"));
        }
        if issuer.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("issuer"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let dup_envelope: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_envelope.is_some() {
            return Err(ReplayJournalError::DuplicateEnvelopeHash(
                envelope_hash.to_string(),
            ));
        }

        let dup_epoch: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE chain_id = ?1 AND rotation_epoch = ?2",
                params![chain_id, rotation_epoch as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_epoch.is_some() {
            return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id: chain_id.to_string(),
                rotation_epoch,
            });
        }

        Self::check_strict_monotonic_rotation_epoch(&tx, chain_id, rotation_epoch)?;

        let insert_res = tx.execute(
            "INSERT INTO slh_dsa_emergency_rotations
             (chain_id, rotation_epoch, envelope_hash, slh_dsa_quorum_root, new_validator_set_hash, recorded_at, issuer)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                chain_id,
                rotation_epoch as i64,
                envelope_hash,
                slh_dsa_quorum_root,
                new_validator_set_hash,
                recorded_at as i64,
                issuer,
            ],
        );

        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                let detail = msg.unwrap_or_default();
                if detail.contains("envelope_hash") {
                    return Err(ReplayJournalError::DuplicateEnvelopeHash(
                        envelope_hash.to_string(),
                    ));
                }
                return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                    chain_id: chain_id.to_string(),
                    rotation_epoch,
                });
            }
            Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
        }

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    pub fn has_slh_dsa_rotation_envelope(
        &self,
        envelope_hash: &str,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn slh_dsa_emergency_rotation_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM slh_dsa_emergency_rotations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }

    /// Persiste atomicamente um envelope de contingência `SLH-DSA-SHA2-128s` sob
    /// `BEGIN IMMEDIATE` com travas `UNIQUE(chain_id, rotation_epoch)`, `UNIQUE(envelope_hash)`
    /// e monotonicidade estrita de `rotation_epoch` por `chain_id`.
    pub fn record_slh_dsa_contingency_envelope(
        &mut self,
        entry: &SlhDsaContingencyEntry,
    ) -> Result<(), ReplayJournalError> {
        if entry.chain_id.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("chain_id"));
        }
        if entry.rotation_epoch == 0 {
            return Err(ReplayJournalError::InvalidInput("rotation_epoch"));
        }
        if entry.envelope_hash.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("envelope_hash"));
        }
        if entry.quorum_root_commitment.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("quorum_root_commitment"));
        }
        if entry.signer_pubkey_hex.trim().is_empty() {
            return Err(ReplayJournalError::InvalidInput("signer_pubkey_hex"));
        }
        if entry.fips205_context.trim().is_empty() || entry.fips205_context.len() > 255 {
            return Err(ReplayJournalError::InvalidInput("fips205_context"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let existing_envelope: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_contingency_journal WHERE envelope_hash = ?1",
                params![entry.envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if existing_envelope.is_some() {
            return Err(ReplayJournalError::DuplicateEnvelopeHash(
                entry.envelope_hash.clone(),
            ));
        }

        let existing_epoch: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_contingency_journal WHERE chain_id = ?1 AND rotation_epoch = ?2",
                params![entry.chain_id, entry.rotation_epoch as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if existing_epoch.is_some() {
            return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id: entry.chain_id.clone(),
                rotation_epoch: entry.rotation_epoch,
            });
        }

        Self::check_strict_monotonic_rotation_epoch(&tx, &entry.chain_id, entry.rotation_epoch)?;

        let insert_res = tx.execute(
            "INSERT INTO slh_dsa_contingency_journal (
                chain_id, rotation_epoch, envelope_hash, quorum_root_commitment,
                signer_pubkey_hex, fips205_context, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.chain_id,
                entry.rotation_epoch as i64,
                entry.envelope_hash,
                entry.quorum_root_commitment,
                entry.signer_pubkey_hex,
                entry.fips205_context,
                entry.recorded_at as i64,
            ],
        );

        match insert_res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                let detail = msg.unwrap_or_default();
                if detail.contains("envelope_hash") {
                    return Err(ReplayJournalError::DuplicateEnvelopeHash(
                        entry.envelope_hash.clone(),
                    ));
                }
                return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                    chain_id: entry.chain_id.clone(),
                    rotation_epoch: entry.rotation_epoch,
                });
            }
            Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
        }

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn check_strict_monotonic_rotation_epoch(
        tx: &rusqlite::Transaction<'_>,
        chain_id: &str,
        rotation_epoch: u64,
    ) -> Result<(), ReplayJournalError> {
        let max_epoch: Option<i64> = tx
            .query_row(
                "SELECT MAX(rotation_epoch) FROM (
                    SELECT rotation_epoch FROM slh_dsa_contingency_journal WHERE chain_id = ?1
                    UNION ALL
                    SELECT rotation_epoch FROM slh_dsa_emergency_rotations WHERE chain_id = ?1
                )",
                params![chain_id],
                |row| row.get(0),
            )
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        if let Some(max_recorded) = max_epoch {
            let max_recorded_u64 = max_recorded.max(0) as u64;
            if rotation_epoch <= max_recorded_u64 {
                return Err(ReplayJournalError::NonMonotonicRotationEpoch {
                    chain_id: chain_id.to_string(),
                    rotation_epoch,
                    max_recorded_epoch: max_recorded_u64,
                });
            }
        }
        Ok(())
    }

    /// Persiste atomicamente um [`VerifiedSlhDsaContingencyEnvelope`] já verificado off-chain
    /// (política de confiança, vínculo canônico e FIPS 205), impondo anti-replay e monotonicidade
    /// estrita de `rotation_epoch` por `chain_id` em uma única transação SQLite `BEGIN IMMEDIATE`
    /// cobrindo `slh_dsa_contingency_journal` e (quando informado) `slh_dsa_emergency_rotations`
    /// (Invariante I-WG-06).
    pub fn record_verified_slh_dsa_contingency_atomic(
        &mut self,
        envelope: VerifiedSlhDsaContingencyEnvelope,
    ) -> Result<(SlhDsaContingencyEntry, bool), ReplayJournalError> {
        let VerifiedSlhDsaContingencyEnvelope {
            entry,
            emergency_rotation,
        } = envelope;

        // Transação única BEGIN IMMEDIATE cobrindo ambas as tabelas WAL.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        let dup_envelope: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_contingency_journal WHERE envelope_hash = ?1
                 UNION ALL
                 SELECT 1 FROM slh_dsa_emergency_rotations WHERE envelope_hash = ?1
                 LIMIT 1",
                params![&entry.envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_envelope.is_some() {
            return Err(ReplayJournalError::DuplicateEnvelopeHash(
                entry.envelope_hash,
            ));
        }

        let dup_epoch: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM slh_dsa_contingency_journal WHERE chain_id = ?1 AND rotation_epoch = ?2
                 UNION ALL
                 SELECT 1 FROM slh_dsa_emergency_rotations WHERE chain_id = ?1 AND rotation_epoch = ?2
                 LIMIT 1",
                params![&entry.chain_id, entry.rotation_epoch as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        if dup_epoch.is_some() {
            return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id: entry.chain_id,
                rotation_epoch: entry.rotation_epoch,
            });
        }

        Self::check_strict_monotonic_rotation_epoch(&tx, &entry.chain_id, entry.rotation_epoch)?;

        let insert_contingency = tx.execute(
            "INSERT INTO slh_dsa_contingency_journal (
                chain_id, rotation_epoch, envelope_hash, quorum_root_commitment,
                signer_pubkey_hex, fips205_context, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &entry.chain_id,
                entry.rotation_epoch as i64,
                &entry.envelope_hash,
                &entry.quorum_root_commitment,
                &entry.signer_pubkey_hex,
                &entry.fips205_context,
                entry.recorded_at as i64,
            ],
        );
        match insert_contingency {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                let detail = msg.unwrap_or_default();
                if detail.contains("envelope_hash") {
                    return Err(ReplayJournalError::DuplicateEnvelopeHash(
                        entry.envelope_hash,
                    ));
                }
                return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                    chain_id: entry.chain_id,
                    rotation_epoch: entry.rotation_epoch,
                });
            }
            Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
        }

        let emergency_rotation_recorded = if let Some(rot) = emergency_rotation {
            let insert_rotation = tx.execute(
                "INSERT INTO slh_dsa_emergency_rotations (
                    chain_id, rotation_epoch, envelope_hash, slh_dsa_quorum_root,
                    new_validator_set_hash, recorded_at, issuer
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &entry.chain_id,
                    entry.rotation_epoch as i64,
                    &entry.envelope_hash,
                    &entry.quorum_root_commitment,
                    &rot.new_validator_set_hash,
                    entry.recorded_at as i64,
                    &rot.issuer,
                ],
            );
            match insert_rotation {
                Ok(_) => true,
                Err(rusqlite::Error::SqliteFailure(err, msg))
                    if err.code == ErrorCode::ConstraintViolation =>
                {
                    let detail = msg.unwrap_or_default();
                    if detail.contains("envelope_hash") {
                        return Err(ReplayJournalError::DuplicateEnvelopeHash(
                            entry.envelope_hash,
                        ));
                    }
                    return Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                        chain_id: entry.chain_id,
                        rotation_epoch: entry.rotation_epoch,
                    });
                }
                Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
            }
        } else {
            false
        };

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok((entry, emergency_rotation_recorded))
    }

    /// Verifica off-chain a política de confiança `SLH-DSA-SHA2-128s` (fail-closed), o vínculo
    /// criptográfico canônico do payload (`ARKHE:L4:SLH_DSA_CONTINGENCY_PAYLOAD:v1`), a assinatura
    /// FIPS 205 com contexto não vazio e a monotonicidade estrita de `rotation_epoch` por `chain_id`,
    /// persistindo `slh_dsa_contingency_journal` e (quando informado) `slh_dsa_emergency_rotations`
    /// em uma única transação SQLite `BEGIN IMMEDIATE` (Invariante I-WG-06).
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
    ) -> Result<(SlhDsaContingencyEntry, bool), ReplayJournalError> {
        let verified = verify_slh_dsa_contingency_envelope(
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
        self.record_verified_slh_dsa_contingency_atomic(verified)
    }

    pub fn has_slh_dsa_rotation_epoch(
        &self,
        chain_id: &str,
        rotation_epoch: u64,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM slh_dsa_emergency_rotations WHERE chain_id = ?1 AND rotation_epoch = ?2
                 UNION ALL
                 SELECT 1 FROM slh_dsa_contingency_journal WHERE chain_id = ?1 AND rotation_epoch = ?2
                 LIMIT 1",
                params![chain_id, rotation_epoch as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn has_slh_dsa_envelope_hash(
        &self,
        envelope_hash: &str,
    ) -> Result<bool, ReplayJournalError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM slh_dsa_contingency_journal WHERE envelope_hash = ?1",
                params![envelope_hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    pub fn slh_dsa_contingency_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM slh_dsa_contingency_journal",
                [],
                |row| row.get(0),
            )
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }

    /// Remove evidências constitucionais expiradas (`epoch < min_epoch`), verifica ausência
    /// de replay e persiste atomicamente os digests consumidos sob `BEGIN IMMEDIATE`.
    pub fn check_and_record_constitutional_evidence(
        &mut self,
        evidence_digests: &[([u8; 32], u64)],
        min_epoch: u64,
        recorded_at: u64,
    ) -> Result<(), ReplayJournalError> {
        if evidence_digests.is_empty() {
            return Err(ReplayJournalError::InvalidInput("evidence_digests"));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        tx.execute(
            "DELETE FROM constitutional_consumed_evidence WHERE epoch < ?1",
            params![min_epoch as i64],
        )
        .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;

        for (digest, epoch) in evidence_digests {
            let digest_hex = hex::encode(digest);
            let existing: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM constitutional_consumed_evidence WHERE evidence_digest = ?1",
                    params![&digest_hex],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
            if existing.is_some() {
                return Err(ReplayJournalError::DuplicateConstitutionalEvidence(
                    digest_hex,
                ));
            }

            let insert_res = tx.execute(
                "INSERT INTO constitutional_consumed_evidence (evidence_digest, epoch, recorded_at)
                 VALUES (?1, ?2, ?3)",
                params![&digest_hex, *epoch as i64, recorded_at as i64],
            );
            match insert_res {
                Ok(_) => {}
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.code == ErrorCode::ConstraintViolation =>
                {
                    return Err(ReplayJournalError::DuplicateConstitutionalEvidence(
                        digest_hex,
                    ));
                }
                Err(e) => return Err(ReplayJournalError::Persistence(e.to_string())),
            }
        }

        tx.commit()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(())
    }

    /// Verifica se um digest de evidência constitucional já foi registrado no diário WAL.
    pub fn has_constitutional_evidence(
        &self,
        evidence_digest: &[u8; 32],
    ) -> Result<bool, ReplayJournalError> {
        let digest_hex = hex::encode(evidence_digest);
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM constitutional_consumed_evidence WHERE evidence_digest = ?1",
                params![digest_hex],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(found.is_some())
    }

    /// Retorna o total de evidências constitucionais atualmente persistidas no diário WAL.
    pub fn constitutional_evidence_count(&self) -> Result<usize, ReplayJournalError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM constitutional_consumed_evidence",
                [],
                |row| row.get(0),
            )
            .map_err(|e| ReplayJournalError::Persistence(e.to_string()))?;
        Ok(count.max(0) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn test_unique_proposal_and_envelope_hash_enforced_across_restart() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("replay.sqlite");

        {
            let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();
            journal
                .record_execution_permit("chain-1", "prop-a", "env-1", 1, 1000, "sidecar-1")
                .expect("primeiro registro deve passar");
            assert!(journal.has_proposal("chain-1", "prop-a").unwrap());
            assert!(journal.has_envelope_hash("env-1").unwrap());
            assert_eq!(journal.execution_permit_count().unwrap(), 1);
        }

        // Reabre simulando reinício do processo
        let mut reopened = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(reopened.execution_permit_count().unwrap(), 1);

        // Mesmo (chain_id, proposal_id) com outro envelope_hash -> falha
        assert_eq!(
            reopened.record_execution_permit("chain-1", "prop-a", "env-2", 1, 1001, "sidecar-2"),
            Err(ReplayJournalError::DuplicateProposal {
                chain_id: "chain-1".to_string(),
                proposal_id: "prop-a".to_string(),
            })
        );

        // Outro proposal_id com mesmo envelope_hash -> falha
        assert_eq!(
            reopened.record_execution_permit("chain-1", "prop-b", "env-1", 1, 1002, "sidecar-2"),
            Err(ReplayJournalError::DuplicateEnvelopeHash(
                "env-1".to_string()
            ))
        );

        // Outro chain_id com mesmo proposal_id mas envelope_hash distinto -> permitido
        reopened
            .record_execution_permit("chain-2", "prop-a", "env-3", 1, 1003, "sidecar-2")
            .expect("chain_id distinto com envelope_hash distinto deve passar");
        assert_eq!(reopened.execution_permit_count().unwrap(), 2);
    }

    #[test]
    fn test_concurrent_workers_cannot_mint_two_permits_for_same_proposal() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("concurrent_replay.sqlite");

        // Inicializa o esquema antes da corrida concorrente
        let _init = GovernanceReplayJournal::open(&db_path).unwrap();

        let workers = 8usize;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);

        for idx in 0..workers {
            let path = db_path.clone();
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut journal = GovernanceReplayJournal::open(&path).unwrap();
                b.wait();
                journal.record_execution_permit(
                    "arkhe-mainnet",
                    "prop-race-1",
                    &format!("env-race-{idx}"),
                    1,
                    1_770_000_000,
                    &format!("worker-{idx}"),
                )
            }));
        }

        let mut successes = 0usize;
        let mut duplicates = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(()) => successes += 1,
                Err(ReplayJournalError::DuplicateProposal { .. }) => duplicates += 1,
                Err(other) => panic!("erro inesperado na corrida WAL: {other:?}"),
            }
        }

        assert_eq!(
            successes, 1,
            "exatamente um worker deve vencer o commit atômico"
        );
        assert_eq!(duplicates, workers - 1);

        let verify = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(verify.execution_permit_count().unwrap(), 1);
    }

    #[test]
    fn test_gateway_rsi_event_replay_and_monotonic_watermark() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("gateway_replay.sqlite");

        let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();
        journal
            .record_gateway_rsi_event(
                "evt-1",
                "acc-1",
                "pub-1",
                100,
                "l4-gateway",
                "prop-1",
                Some("env-gw-1"),
                105,
            )
            .unwrap();

        assert_eq!(
            journal.record_gateway_rsi_event(
                "evt-1",
                "acc-2",
                "pub-1",
                101,
                "l4-gateway",
                "prop-2",
                None,
                106,
            ),
            Err(ReplayJournalError::DuplicateEventId("evt-1".to_string()))
        );

        assert_eq!(
            journal.record_gateway_rsi_event(
                "evt-2",
                "acc-1",
                "pub-1",
                101,
                "l4-gateway",
                "prop-2",
                None,
                106,
            ),
            Err(ReplayJournalError::DuplicateAccumulatorCheckpoint(
                "acc-1".to_string()
            ))
        );

        assert_eq!(
            journal.record_gateway_rsi_event(
                "evt-3",
                "acc-3",
                "pub-1",
                99,
                "l4-gateway",
                "prop-3",
                None,
                107,
            ),
            Err(ReplayJournalError::StaleTimestampWatermark {
                publisher: "pub-1".to_string(),
                created_at: 99,
                watermark: 100,
            })
        );
    }

    #[test]
    fn test_slh_dsa_emergency_rotation_replay_rejected() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("slh_dsa_emergency_replay.sqlite");

        {
            let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();
            journal
                .record_slh_dsa_emergency_rotation(
                    "arkhe-mainnet",
                    2,
                    "slh-env-hash-001",
                    "slh-quorum-root-v1",
                    "valset-epoch-2",
                    1_770_000_100,
                    "constitutional-quorum",
                )
                .expect("primeira rotação emergencial SLH-DSA deve ser persistida");

            assert!(journal
                .has_slh_dsa_rotation_envelope("slh-env-hash-001")
                .unwrap());
            assert!(journal
                .has_slh_dsa_rotation_epoch("arkhe-mainnet", 2)
                .unwrap());
            assert_eq!(journal.slh_dsa_emergency_rotation_count().unwrap(), 1);
        }

        // Reabre o banco simulando reinício do processo e valida bloqueio de replay.
        let mut reopened = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(reopened.slh_dsa_emergency_rotation_count().unwrap(), 1);

        // Replay pelo mesmo envelope_hash em outra época deve falhar fail-closed.
        assert_eq!(
            reopened.record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                3,
                "slh-env-hash-001",
                "slh-quorum-root-v1",
                "valset-epoch-3",
                1_770_000_200,
                "constitutional-quorum",
            ),
            Err(ReplayJournalError::DuplicateEnvelopeHash(
                "slh-env-hash-001".to_string()
            ))
        );

        // Replay pela mesma (chain_id, rotation_epoch) com envelope_hash distinto deve falhar.
        assert_eq!(
            reopened.record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                2,
                "slh-env-hash-002",
                "slh-quorum-root-v1",
                "valset-epoch-2-alt",
                1_770_000_300,
                "constitutional-quorum",
            ),
            Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id: "arkhe-mainnet".to_string(),
                rotation_epoch: 2,
            })
        );

        // Época zero ou campos vazios devem falhar fail-closed.
        assert_eq!(
            reopened.record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                0,
                "slh-env-hash-003",
                "slh-quorum-root-v1",
                "valset-epoch-0",
                1_770_000_400,
                "constitutional-quorum",
            ),
            Err(ReplayJournalError::InvalidInput("rotation_epoch"))
        );

        // Nova época com novo envelope_hash deve ser aceita.
        reopened
            .record_slh_dsa_emergency_rotation(
                "arkhe-mainnet",
                3,
                "slh-env-hash-003",
                "slh-quorum-root-v1",
                "valset-epoch-3",
                1_770_000_500,
                "constitutional-quorum",
            )
            .expect("nova época SLH-DSA com novo envelope_hash deve passar");
        assert_eq!(reopened.slh_dsa_emergency_rotation_count().unwrap(), 2);
    }

    #[test]
    fn test_slh_dsa_contingency_journal_blocks_replay_across_restarts() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("slh_dsa_contingency.sqlite");

        let seed = [0x33u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN];
        let kp = arkhe_crypto::SlhDsa128sKeyPair::from_seed(&seed)
            .expect("derivação determinística SLH-DSA-128s");
        let untrusted_kp = arkhe_crypto::SlhDsa128sKeyPair::from_seed(
            &[0x99u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN],
        )
        .expect("derivação determinística SLH-DSA-128s não confiável");
        let ctx = arkhe_crypto::FIPS205_CTX_L4_CONTINGENCY_V1;
        let commitment = *blake3::hash(b"slh-dsa-quorum-root-epoch-2").as_bytes();
        let valset_hash = hex::encode(blake3::hash(b"valset-epoch-2").as_bytes());
        let rotation_params = SlhDsaEmergencyRotationParams {
            new_validator_set_hash: valset_hash.clone(),
            issuer: "constitutional-quorum".to_string(),
        };
        let canonical_ep2 = SlhDsaContingencyCanonicalPayload {
            chain_id: "arkhe-mainnet".to_string(),
            rotation_epoch: 2,
            quorum_root_commitment: commitment,
            new_validator_set_hash: Some(valset_hash),
        }
        .to_canonical_bytes()
        .unwrap();
        let sig_ep2 = kp
            .sign_deterministic_with_context(&canonical_ep2, ctx)
            .expect("assinatura SLH-DSA-128s válida");
        let trust_policy =
            SlhDsaContingencyTrustPolicy::with_trusted_signers([hex::encode(&kp.public.key_bytes)]);

        let recorded_entry = {
            let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();

            // Política vazia (fail-closed) rejeita antes de verificar/persistir.
            assert!(matches!(
                journal.verify_and_record_slh_dsa_contingency_atomic(
                    "arkhe-mainnet",
                    2,
                    &canonical_ep2,
                    &kp.public.key_bytes,
                    &sig_ep2.sig_bytes,
                    ctx,
                    commitment,
                    1_770_000_100,
                    &SlhDsaContingencyTrustPolicy::fail_closed(),
                    Some(&rotation_params),
                ),
                Err(ReplayJournalError::UntrustedSlhDsaSigner(_))
            ));

            // Signatário fora da allowlist é rejeitado (fail-closed).
            assert!(matches!(
                journal.verify_and_record_slh_dsa_contingency_atomic(
                    "arkhe-mainnet",
                    2,
                    &canonical_ep2,
                    &untrusted_kp.public.key_bytes,
                    &sig_ep2.sig_bytes,
                    ctx,
                    commitment,
                    1_770_000_100,
                    &trust_policy,
                    Some(&rotation_params),
                ),
                Err(ReplayJournalError::UntrustedSlhDsaSigner(_))
            ));

            // Payload não canônico (sem vínculo criptográfico) é rejeitado.
            assert!(matches!(
                journal.verify_and_record_slh_dsa_contingency_atomic(
                    "arkhe-mainnet",
                    2,
                    b"payload-arbitrario-sem-vinculo",
                    &kp.public.key_bytes,
                    &sig_ep2.sig_bytes,
                    ctx,
                    commitment,
                    1_770_000_100,
                    &trust_policy,
                    Some(&rotation_params),
                ),
                Err(ReplayJournalError::UnboundSlhDsaPayload(_))
            ));

            // Contexto FIPS 205 vazio é rejeitado antes de persistir.
            assert!(matches!(
                journal.verify_and_record_slh_dsa_contingency_atomic(
                    "arkhe-mainnet",
                    2,
                    &canonical_ep2,
                    &kp.public.key_bytes,
                    &sig_ep2.sig_bytes,
                    b"",
                    commitment,
                    1_770_000_100,
                    &trust_policy,
                    Some(&rotation_params),
                ),
                Err(ReplayJournalError::InvalidInput("fips205_context"))
            ));

            // Assinatura adulterada é rejeitada antes de persistir.
            let mut bad_sig = sig_ep2.sig_bytes.clone();
            bad_sig[0] ^= 0xff;
            assert!(matches!(
                journal.verify_and_record_slh_dsa_contingency_atomic(
                    "arkhe-mainnet",
                    2,
                    &canonical_ep2,
                    &kp.public.key_bytes,
                    &bad_sig,
                    ctx,
                    commitment,
                    1_770_000_100,
                    &trust_policy,
                    Some(&rotation_params),
                ),
                Err(ReplayJournalError::InvalidSlhDsaEnvelope(_))
            ));
            assert_eq!(journal.slh_dsa_contingency_count().unwrap(), 0);
            assert_eq!(journal.slh_dsa_emergency_rotation_count().unwrap(), 0);

            // Registro válido é verificado off-chain e persistido atomicamente em ambas as tabelas WAL.
            let (entry, rotation_recorded) = journal
                .verify_and_record_slh_dsa_contingency_atomic(
                    "arkhe-mainnet",
                    2,
                    &canonical_ep2,
                    &kp.public.key_bytes,
                    &sig_ep2.sig_bytes,
                    ctx,
                    commitment,
                    1_770_000_100,
                    &trust_policy,
                    Some(&rotation_params),
                )
                .expect("primeiro envelope SLH-DSA-128s válido deve ser persistido");
            assert!(rotation_recorded);
            assert!(journal
                .has_slh_dsa_rotation_epoch("arkhe-mainnet", 2)
                .unwrap());
            assert!(journal
                .has_slh_dsa_envelope_hash(&entry.envelope_hash)
                .unwrap());
            assert!(journal
                .has_slh_dsa_rotation_envelope(&entry.envelope_hash)
                .unwrap());
            assert_eq!(journal.slh_dsa_contingency_count().unwrap(), 1);
            assert_eq!(journal.slh_dsa_emergency_rotation_count().unwrap(), 1);
            entry
        };

        // Reabre o banco simulando reinício do processo L4.
        let mut reopened = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(reopened.slh_dsa_contingency_count().unwrap(), 1);
        assert_eq!(reopened.slh_dsa_emergency_rotation_count().unwrap(), 1);
        assert!(reopened
            .has_slh_dsa_rotation_epoch("arkhe-mainnet", 2)
            .unwrap());
        assert!(reopened
            .has_slh_dsa_envelope_hash(&recorded_entry.envelope_hash)
            .unwrap());

        // Repetição da mesma (chain_id, rotation_epoch) com outro envelope_hash falha.
        let mut same_epoch_other_hash = recorded_entry.clone();
        same_epoch_other_hash.envelope_hash = "other-envelope-hash-epoch-2".to_string();
        assert_eq!(
            reopened.record_slh_dsa_contingency_envelope(&same_epoch_other_hash),
            Err(ReplayJournalError::DuplicateSlhDsaRotationEpoch {
                chain_id: "arkhe-mainnet".to_string(),
                rotation_epoch: 2,
            })
        );

        // Repetição do mesmo envelope_hash em outra época/chain falha.
        let mut same_hash_other_epoch = recorded_entry.clone();
        same_hash_other_epoch.rotation_epoch = 3;
        assert_eq!(
            reopened.record_slh_dsa_contingency_envelope(&same_hash_other_epoch),
            Err(ReplayJournalError::DuplicateEnvelopeHash(
                recorded_entry.envelope_hash.clone()
            ))
        );

        // Época regressiva (rotation_epoch = 1 após época 2) falha com NonMonotonicRotationEpoch.
        let mut regressive_entry = recorded_entry.clone();
        regressive_entry.rotation_epoch = 1;
        regressive_entry.envelope_hash = "regressive-envelope-hash-epoch-1".to_string();
        assert_eq!(
            reopened.record_slh_dsa_contingency_envelope(&regressive_entry),
            Err(ReplayJournalError::NonMonotonicRotationEpoch {
                chain_id: "arkhe-mainnet".to_string(),
                rotation_epoch: 1,
                max_recorded_epoch: 2,
            })
        );
        assert_eq!(reopened.slh_dsa_contingency_count().unwrap(), 1);

        // Nova época estritamente maior (rotation_epoch = 3) com payload canônico válido é aceita.
        let commitment3 = *blake3::hash(b"slh-dsa-quorum-root-epoch-3").as_bytes();
        let canonical_ep3 = SlhDsaContingencyCanonicalPayload {
            chain_id: "arkhe-mainnet".to_string(),
            rotation_epoch: 3,
            quorum_root_commitment: commitment3,
            new_validator_set_hash: None,
        }
        .to_canonical_bytes()
        .unwrap();
        let sig3 = kp
            .sign_deterministic_with_context(&canonical_ep3, ctx)
            .expect("assinatura SLH-DSA-128s época 3");
        let (_, rotation_recorded_3) = reopened
            .verify_and_record_slh_dsa_contingency_atomic(
                "arkhe-mainnet",
                3,
                &canonical_ep3,
                &kp.public.key_bytes,
                &sig3.sig_bytes,
                ctx,
                commitment3,
                1_770_000_200,
                &trust_policy,
                None,
            )
            .expect("época 3 com envelope canônico distinto deve passar");
        assert!(!rotation_recorded_3);
        assert_eq!(reopened.slh_dsa_contingency_count().unwrap(), 2);
        assert_eq!(reopened.slh_dsa_emergency_rotation_count().unwrap(), 1);
    }

    #[test]
    fn test_constitutional_consumed_evidence_persists_prunes_and_is_atomic() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("constitutional_replay.sqlite");

        let d1 = [0x11u8; 32];
        let d2 = [0x22u8; 32];
        let d3 = [0x33u8; 32];

        {
            let mut journal = GovernanceReplayJournal::open(&db_path).unwrap();
            journal
                .check_and_record_constitutional_evidence(&[(d1, 1), (d2, 2)], 0, 1_770_000_000)
                .expect("primeiro lote constitucional deve ser persistido");
            assert!(journal.has_constitutional_evidence(&d1).unwrap());
            assert!(journal.has_constitutional_evidence(&d2).unwrap());
            assert_eq!(journal.constitutional_evidence_count().unwrap(), 2);

            // Atomicidade: d3 é novo mas d2 já foi consumido -> transação inteira sofre rollback
            let err = journal
                .check_and_record_constitutional_evidence(&[(d3, 2), (d2, 2)], 0, 1_770_000_010)
                .unwrap_err();
            assert_eq!(
                err,
                ReplayJournalError::DuplicateConstitutionalEvidence(hex::encode(d2))
            );
            assert!(
                !journal.has_constitutional_evidence(&d3).unwrap(),
                "d3 não pode vazar em caso de rollback atômico"
            );
        }

        // Reinício: d1 e d2 continuam bloqueados; poda por min_epoch=2 remove d1 (epoch 1)
        let mut reopened = GovernanceReplayJournal::open(&db_path).unwrap();
        assert_eq!(reopened.constitutional_evidence_count().unwrap(), 2);
        assert_eq!(
            reopened.check_and_record_constitutional_evidence(&[(d1, 1)], 1, 1_770_000_020),
            Err(ReplayJournalError::DuplicateConstitutionalEvidence(
                hex::encode(d1)
            ))
        );

        reopened
            .check_and_record_constitutional_evidence(&[(d3, 4)], 2, 1_770_000_030)
            .expect("registro com poda de min_epoch=2 deve suceder");
        assert!(!reopened.has_constitutional_evidence(&d1).unwrap());
        assert!(reopened.has_constitutional_evidence(&d2).unwrap());
        assert!(reopened.has_constitutional_evidence(&d3).unwrap());
        assert_eq!(reopened.constitutional_evidence_count().unwrap(), 2);
    }
}
