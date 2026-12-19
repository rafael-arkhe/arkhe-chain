//! Contrato canônico cross-language do Effect Ledger (`arkhe.effect-ledger.v1`).
//!
//! Define a fonte única de verdade em Rust para estados, transições válidas,
//! serialização JSON determinística e validação fail-closed na fronteira
//! Rust ↔ Python (`rafael-arkhe/quadratic-agi:packages/agi-core/src/agi_core/receipt_kernel.py`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// Identificador canônico imutável da versão do schema do Effect Ledger.
pub const EFFECT_LEDGER_SCHEMA_VERSION: &str = "arkhe.effect-ledger.v1";

/// Separador de domínio criptográfico do manifesto de schema do Effect Ledger.
pub const EFFECT_LEDGER_SCHEMA_DOMAIN: &[u8] = b"ARKHE:EFFECT_LEDGER:SCHEMA:v1\0";

/// Separador de domínio criptográfico dos registros de transição do Effect Ledger.
pub const EFFECT_LEDGER_TRANSITION_DOMAIN: &[u8] = b"ARKHE:EFFECT_LEDGER:TRANSITION:v1\0";

/// Estados canônicos do ciclo de vida do Effect Ledger.
///
/// A serialização wire utiliza exatamente os rótulos canônicos cross-language:
/// `Prepare`, `Execute`, `Commit`, `Compensate` e `RECONCILIATION_REQUIRED`.
/// Qualquer outro rótulo é rejeitado em modo estritamente fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EffectLedgerState {
    #[serde(rename = "Prepare")]
    Prepare,
    #[serde(rename = "Execute")]
    Execute,
    #[serde(rename = "Commit")]
    Commit,
    #[serde(rename = "Compensate")]
    Compensate,
    #[serde(rename = "RECONCILIATION_REQUIRED")]
    ReconciliationRequired,
}

/// Ordem canônica dos cinco estados do Effect Ledger.
pub const CANONICAL_EFFECT_STATES: [EffectLedgerState; 5] = [
    EffectLedgerState::Prepare,
    EffectLedgerState::Execute,
    EffectLedgerState::Commit,
    EffectLedgerState::Compensate,
    EffectLedgerState::ReconciliationRequired,
];

/// Matriz canônica das sete transições permitidas no Effect Ledger.
pub const CANONICAL_EFFECT_TRANSITIONS: [(EffectLedgerState, EffectLedgerState); 7] = [
    (EffectLedgerState::Prepare, EffectLedgerState::Execute),
    (EffectLedgerState::Prepare, EffectLedgerState::Compensate),
    (EffectLedgerState::Execute, EffectLedgerState::Commit),
    (EffectLedgerState::Execute, EffectLedgerState::Compensate),
    (
        EffectLedgerState::Execute,
        EffectLedgerState::ReconciliationRequired,
    ),
    (
        EffectLedgerState::ReconciliationRequired,
        EffectLedgerState::Commit,
    ),
    (
        EffectLedgerState::ReconciliationRequired,
        EffectLedgerState::Compensate,
    ),
];

/// Erros determinísticos fail-closed do contrato do Effect Ledger.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EffectLedgerError {
    #[error("FAIL_CLOSED: estado desconhecido do Effect Ledger: {0:?}")]
    UnknownState(String),
    #[error("FAIL_CLOSED: transição inválida do Effect Ledger: {from} -> {to}")]
    InvalidTransition {
        from: EffectLedgerState,
        to: EffectLedgerState,
    },
    #[error("FAIL_CLOSED: schema_version divergente no Effect Ledger: esperado {expected:?}, recebido {actual:?}")]
    SchemaVersionMismatch { expected: String, actual: String },
    #[error("FAIL_CLOSED: campo {field} inválido no Effect Ledger: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("FAIL_CLOSED: payload JSON inválido do Effect Ledger: {0}")]
    InvalidJson(String),
    #[error("FAIL_CLOSED: estado persistido inválido em broker_dispatches: status={status:?}, has_receipt={has_receipt}")]
    InvalidPersistedSlotState { status: String, has_receipt: bool },
}

impl EffectLedgerState {
    /// Retorna o rótulo canônico de fio (wire) compartilhado entre Rust e Python.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Prepare => "Prepare",
            Self::Execute => "Execute",
            Self::Commit => "Commit",
            Self::Compensate => "Compensate",
            Self::ReconciliationRequired => "RECONCILIATION_REQUIRED",
        }
    }

    /// Indica se o estado é terminal (sem transições de saída permitidas).
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Commit | Self::Compensate)
    }

    /// Mapeia explicitamente uma linha persistida de `broker_dispatches` (PostgreSQL)
    /// para o estado canônico do Effect Ledger, rejeitando em modo fail-closed qualquer
    /// combinação desconhecida ou inconsistente entre `status` e presença de `receipt`.
    pub fn from_persisted_slot_status(
        status: &str,
        has_receipt: bool,
    ) -> Result<Self, EffectLedgerError> {
        match (status, has_receipt) {
            ("UNCERTAIN", false) | ("Execute", false) => Ok(Self::Execute),
            ("COMPLETED", true) | ("Commit", true) => Ok(Self::Commit),
            ("RECONCILIATION_REQUIRED", false) => Ok(Self::ReconciliationRequired),
            ("Prepare", false) => Ok(Self::Prepare),
            ("Compensate", false) => Ok(Self::Compensate),
            _ => Err(EffectLedgerError::InvalidPersistedSlotState {
                status: status.to_owned(),
                has_receipt,
            }),
        }
    }

    /// Traduz um estado canônico para o valor de coluna `status` exigido pela
    /// constraint SQL de `broker_dispatches`.
    pub fn to_pg_slot_status(&self) -> Result<&'static str, EffectLedgerError> {
        match self {
            Self::Execute => Ok("UNCERTAIN"),
            Self::Commit => Ok("COMPLETED"),
            Self::ReconciliationRequired => Ok("RECONCILIATION_REQUIRED"),
            Self::Prepare | Self::Compensate => Err(EffectLedgerError::InvalidField {
                field: "status",
                reason: format!(
                    "estado {} não possui representação direta na tabela legada broker_dispatches",
                    self.as_str()
                ),
            }),
        }
    }
}

impl fmt::Display for EffectLedgerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EffectLedgerState {
    type Err = EffectLedgerError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        parse_effect_state(raw)
    }
}

/// Interpreta um estado canônico do Effect Ledger a partir de string wire exata.
///
/// Rejeita em modo fail-closed qualquer variação de capitalização, espaço extra,
/// apelido legado ou valor desconhecido.
pub fn parse_effect_state(raw: &str) -> Result<EffectLedgerState, EffectLedgerError> {
    match raw {
        "Prepare" => Ok(EffectLedgerState::Prepare),
        "Execute" => Ok(EffectLedgerState::Execute),
        "Commit" => Ok(EffectLedgerState::Commit),
        "Compensate" => Ok(EffectLedgerState::Compensate),
        "RECONCILIATION_REQUIRED" => Ok(EffectLedgerState::ReconciliationRequired),
        _ => Err(EffectLedgerError::UnknownState(raw.to_owned())),
    }
}

/// Valida em modo fail-closed se a transição `from -> to` pertence à matriz canônica.
pub fn validate_effect_transition(
    from: EffectLedgerState,
    to: EffectLedgerState,
) -> Result<(), EffectLedgerError> {
    if CANONICAL_EFFECT_TRANSITIONS.contains(&(from, to)) {
        Ok(())
    } else {
        Err(EffectLedgerError::InvalidTransition { from, to })
    }
}

/// Valida que uma string hexadecimal possui exatamente 64 caracteres hexadecimais minúsculos.
fn validate_lower_hex_64(value: &str, field: &'static str) -> Result<(), EffectLedgerError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(EffectLedgerError::InvalidField {
            field,
            reason: "deve conter exatamente 64 caracteres hexadecimais minúsculos".into(),
        });
    }
    Ok(())
}

/// Registro canônico de transição do Effect Ledger com serialização JSON determinística.
///
/// IMPORTANTE: A ordem de declaração dos campos segue estritamente ordem lexicográfica
/// (`fence`, `from_state`, `operation_id`, `reason`, `receipt_digest`, `schema_version`,
/// `to_state`) para garantir bytes JSON idênticos ao `json.dumps(..., sort_keys=True,
/// separators=(",", ":"))` do Python.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectLedgerTransitionRecord {
    pub fence: u64,
    pub from_state: EffectLedgerState,
    pub operation_id: String,
    pub reason: Option<String>,
    pub receipt_digest: Option<String>,
    pub schema_version: String,
    pub to_state: EffectLedgerState,
}

impl EffectLedgerTransitionRecord {
    /// Constrói e valida um registro canônico de transição em modo fail-closed.
    pub fn new(
        operation_id: impl Into<String>,
        from_state: EffectLedgerState,
        to_state: EffectLedgerState,
        fence: u64,
        receipt_digest: Option<String>,
        reason: Option<String>,
    ) -> Result<Self, EffectLedgerError> {
        let record = Self {
            fence,
            from_state,
            operation_id: operation_id.into(),
            reason,
            receipt_digest,
            schema_version: EFFECT_LEDGER_SCHEMA_VERSION.to_owned(),
            to_state,
        };
        record.validate()?;
        Ok(record)
    }

    /// Verifica todas as invariantes fail-closed do registro de transição.
    pub fn validate(&self) -> Result<(), EffectLedgerError> {
        if self.schema_version != EFFECT_LEDGER_SCHEMA_VERSION {
            return Err(EffectLedgerError::SchemaVersionMismatch {
                expected: EFFECT_LEDGER_SCHEMA_VERSION.to_owned(),
                actual: self.schema_version.clone(),
            });
        }
        if self.fence == 0 {
            return Err(EffectLedgerError::InvalidField {
                field: "fence",
                reason: "fence monotônico deve ser >= 1".into(),
            });
        }
        validate_lower_hex_64(&self.operation_id, "operation_id")?;
        validate_effect_transition(self.from_state, self.to_state)?;

        match (&self.to_state, &self.receipt_digest) {
            (EffectLedgerState::Commit, Some(digest)) => {
                validate_lower_hex_64(digest, "receipt_digest")?;
            }
            (EffectLedgerState::Commit, None) => {
                return Err(EffectLedgerError::InvalidField {
                    field: "receipt_digest",
                    reason: "transição para Commit exige receipt_digest de 64 hex minúsculos"
                        .into(),
                });
            }
            (_, Some(_)) => {
                return Err(EffectLedgerError::InvalidField {
                    field: "receipt_digest",
                    reason: "receipt_digest só é permitido quando to_state == Commit".into(),
                });
            }
            (_, None) => {}
        }

        if self.to_state == EffectLedgerState::ReconciliationRequired {
            match &self.reason {
                Some(r) if !r.trim().is_empty() => {}
                _ => {
                    return Err(EffectLedgerError::InvalidField {
                        field: "reason",
                        reason: "transição para RECONCILIATION_REQUIRED exige motivo não vazio"
                            .into(),
                    });
                }
            }
        } else if let Some(r) = &self.reason {
            if r.trim().is_empty() {
                return Err(EffectLedgerError::InvalidField {
                    field: "reason",
                    reason: "motivo opcional não pode ser string vazia ou apenas espaços".into(),
                });
            }
        }

        Ok(())
    }

    /// Serializa o registro em JSON compacto com chaves em ordem lexicográfica determinística.
    pub fn to_canonical_json(&self) -> Result<String, EffectLedgerError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|e| EffectLedgerError::InvalidJson(e.to_string()))
    }

    /// Calcula o digest determinístico `SHA-256` sobre o domínio canônico e o JSON compacto.
    pub fn canonical_digest_sha256(&self) -> Result<String, EffectLedgerError> {
        let json = self.to_canonical_json()?;
        let mut hasher = Sha256::new();
        hasher.update(EFFECT_LEDGER_TRANSITION_DOMAIN);
        hasher.update(json.as_bytes());
        Ok(hex::encode(hasher.finalize()))
    }
}

/// Desserializa e valida um registro de transição JSON recebido na fronteira Rust ↔ Python.
///
/// Rejeita em modo fail-closed campos desconhecidos, estados desconhecidos, versão de
/// schema divergente e transições inválidas.
pub fn parse_effect_ledger_transition_json(
    raw_json: &str,
) -> Result<EffectLedgerTransitionRecord, EffectLedgerError> {
    let record: EffectLedgerTransitionRecord = serde_json::from_str(raw_json)
        .map_err(|e| EffectLedgerError::InvalidJson(e.to_string()))?;
    record.validate()?;
    Ok(record)
}

#[derive(Serialize)]
struct CanonicalSchemaManifest<'a> {
    schema_version: &'a str,
    states: [&'a str; 5],
    transitions: [[&'a str; 2]; 7],
}

/// Serializa o manifesto canônico de estados e transições em JSON determinístico compacto.
pub fn canonical_schema_json() -> String {
    let manifest = CanonicalSchemaManifest {
        schema_version: EFFECT_LEDGER_SCHEMA_VERSION,
        states: CANONICAL_EFFECT_STATES.map(|s| s.as_str()),
        transitions: CANONICAL_EFFECT_TRANSITIONS.map(|(from, to)| [from.as_str(), to.as_str()]),
    };
    serde_json::to_string(&manifest).expect("manifesto estático do Effect Ledger é serializável")
}

/// Calcula o digest `SHA-256` canônico do manifesto de schema do Effect Ledger.
pub fn canonical_schema_digest_sha256() -> String {
    let json = canonical_schema_json();
    let mut hasher = Sha256::new();
    hasher.update(EFFECT_LEDGER_SCHEMA_DOMAIN);
    hasher.update(json.as_bytes());
    hex::encode(hasher.finalize())
}
