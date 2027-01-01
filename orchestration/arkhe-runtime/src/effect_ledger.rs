//! Contrato canônico cross-language do Effect Ledger (`arkhe.effect-ledger.v1`).
//!
//! Define a fonte única de verdade em Rust para estados, transições válidas,
//! serialização JSON determinística e validação fail-closed na fronteira
//! Rust ↔ Python (`rafael-arkhe/quadratic-agi:packages/agi-core/src/agi_core/receipt_kernel.py`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;
use unicode_normalization::{is_nfc, UnicodeNormalization};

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
/// (`fence`, `from_state`, `inner_probe_digest`, `operation_id`, `reason`, `receipt_digest`,
/// `schema_version`, `to_state`) para garantir bytes JSON idênticos ao
/// `json.dumps(..., sort_keys=True, separators=(",", ":"))` / JCS do Python.
/// O campo `inner_probe_digest` (gate INT-G1) é omitido quando `None` para preservar
/// compatibilidade retroativa com vetores canônicos sem sondagem interna.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectLedgerTransitionRecord {
    pub fence: u64,
    pub from_state: EffectLedgerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_probe_digest: Option<String>,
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
            inner_probe_digest: None,
            operation_id: operation_id.into(),
            reason,
            receipt_digest,
            schema_version: EFFECT_LEDGER_SCHEMA_VERSION.to_owned(),
            to_state,
        };
        record.validate()?;
        Ok(record)
    }

    /// Anexa e valida um `inner_probe_digest` (gate INT-G1) em modo fail-closed.
    pub fn with_inner_probe_digest(
        mut self,
        inner_probe_digest: impl Into<String>,
    ) -> Result<Self, EffectLedgerError> {
        self.inner_probe_digest = Some(inner_probe_digest.into());
        self.validate()?;
        Ok(self)
    }

    /// Valida o registro exigindo `inner_probe_digest` válido quando `require_inner_probing`
    /// está ativo em transições para `Commit` (gate INT-G1 fail-closed).
    pub fn validate_with_inner_probing(
        &self,
        require_inner_probing: bool,
    ) -> Result<(), EffectLedgerError> {
        self.validate()?;
        if require_inner_probing
            && self.to_state == EffectLedgerState::Commit
            && self.inner_probe_digest.is_none()
        {
            return Err(EffectLedgerError::InvalidField {
                field: "inner_probe_digest",
                reason: "gate INT-G1 (require_inner_probing=true) exige inner_probe_digest válido na transição para Commit".into(),
            });
        }
        Ok(())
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

        if let Some(digest) = &self.inner_probe_digest {
            validate_lower_hex_64(digest, "inner_probe_digest")?;
        }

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

/// Separador de domínio criptográfico para derivar `operation_id` canônico de ordens de quarentena L10.
pub const QUARANTINE_OPERATION_ID_DOMAIN: &[u8] = b"ARKHE:QUARANTINE:OPERATION_ID:v1\0";

/// Deriva um `operation_id` determinístico de 64 caracteres hexadecimais minúsculos
/// a partir de um `order_id` de quarentena L10 para compatibilidade com [`EffectLedgerTransitionRecord`].
#[must_use]
pub fn quarantine_operation_id_hex(order_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(QUARANTINE_OPERATION_ID_DOMAIN);
    hasher.update(order_id.as_bytes());
    hex::encode(hasher.finalize())
}

/// Representação JSON serializável e canônica de uma `NetworkQuarantineOrder` assinada
/// para persistência durável no ledger transacional de quarentena L10.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineOrderSnapshot {
    pub protocol_version: String,
    pub order_id: String,
    pub issuer_hub_id: String,
    pub region_id: String,
    pub reason: String,
    pub coherence_score_e6: u64,
    pub threshold_e6: u64,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub canonical_digest_hex: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
    #[serde(default)]
    pub ood_hold_state: i32,
}

/// Normaliza e valida um `target_instance_id` na fronteira F0.1:
/// rejeita strings vazias, compostas apenas por espaços ou com caracteres de controle,
/// e normaliza o identificador para forma canônica UTF-8 NFC.
pub fn normalize_target_instance_id(raw: &str) -> Result<String, EffectLedgerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EffectLedgerError::InvalidField {
            field: "target_instance_id",
            reason: "target_instance_id não pode ser vazio ou conter apenas espaços".into(),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(EffectLedgerError::InvalidField {
            field: "target_instance_id",
            reason: "target_instance_id não pode conter caracteres de controle".into(),
        });
    }
    Ok(trimmed.nfc().collect())
}

/// Valida um `target_instance_id` já persistido em WAL (F0.1 estrito):
/// exige não vazio, sem espaços nas bordas, sem caracteres de controle e já em UTF-8 NFC.
pub fn validate_persisted_target_instance_id(value: &str) -> Result<(), EffectLedgerError> {
    if value.trim().is_empty() || value != value.trim() {
        return Err(EffectLedgerError::InvalidField {
            field: "target_instance_id",
            reason:
                "target_instance_id persistido não pode ser vazio nem conter espaços nas bordas"
                    .into(),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(EffectLedgerError::InvalidField {
            field: "target_instance_id",
            reason: "target_instance_id persistido não pode conter caracteres de controle".into(),
        });
    }
    if !is_nfc(value) {
        return Err(EffectLedgerError::InvalidField {
            field: "target_instance_id",
            reason: "target_instance_id persistido deve estar em forma normal UTF-8 NFC".into(),
        });
    }
    Ok(())
}

/// Entrada transacional de quarentena L10 vinculada à máquina de estados [`EffectLedgerState`].
///
/// Governa o ciclo de vida `Prepare -> Execute -> Commit | ReconciliationRequired | Compensate`
/// por `order_id` e lista determinística de `peer_hub_ids` pendentes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineLedgerEntry {
    pub order_id: String,
    pub operation_id: String,
    pub state: EffectLedgerState,
    pub fence: u64,
    pub pending_peer_hub_ids: Vec<String>,
    pub acked_peer_hub_ids: Vec<String>,
    pub order: QuarantineOrderSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub updated_at_unix: i64,
}

impl QuarantineLedgerEntry {
    /// Retorna `true` se a entrada ainda exige reconciliação ou conclusão fail-closed
    /// (qualquer estado não terminal: `Prepare`, `Execute` ou `ReconciliationRequired`).
    #[must_use]
    pub const fn requires_reconciliation(&self) -> bool {
        !self.state.is_terminal()
    }

    /// Retorna `true` se a entrada mantém a quarentena local ativa em `now_unix`.
    ///
    /// Entradas não terminais (`Prepare`, `Execute`, `ReconciliationRequired`) permanecem
    /// ativas em modo estritamente fail-closed independentemente de `expires_at_unix`
    /// até reconciliação confirmada (`Commit` ou `Compensate`).
    #[must_use]
    pub fn is_quarantine_active(&self, now_unix: i64) -> bool {
        match self.state {
            EffectLedgerState::Prepare
            | EffectLedgerState::Execute
            | EffectLedgerState::ReconciliationRequired => true,
            EffectLedgerState::Commit => self.order.expires_at_unix > now_unix,
            EffectLedgerState::Compensate => false,
        }
    }
}

/// Código normativo de falha fechada para divergência entre índice secundário e tabela autoritativa (`DB-T13` / `DB-ASI-I05`).
pub const ERR_DB_ASI_INDEX_TABLE_DRIFT: &str = "ERR_DB_ASI_INDEX_TABLE_DRIFT";

/// Erros determinísticos fail-closed do armazenamento transacional de quarentena L10.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QuarantineLedgerError {
    #[error("FAIL_CLOSED: erro de contrato do Effect Ledger na quarentena L10: {0}")]
    Contract(#[from] EffectLedgerError),
    #[error("FAIL_CLOSED: ordem de quarentena '{0}' já existe no QuarantineLedgerStore")]
    DuplicateOrder(String),
    #[error("FAIL_CLOSED: ordem de quarentena '{0}' não encontrada no QuarantineLedgerStore")]
    OrderNotFound(String),
    #[error("FAIL_CLOSED: erro de persistência WAL no QuarantineLedgerStore: {0}")]
    Persistence(String),
    #[error("FAIL_CLOSED: WAL corrompido no QuarantineLedgerStore: {0}")]
    CorruptedWal(String),
    #[error("FAIL_CLOSED: lock interno envenenado no QuarantineLedgerStore")]
    LockPoisoned,
    #[error(
        "FAIL_CLOSED: ERR_DB_ASI_INDEX_TABLE_DRIFT: divergência entre índice secundário e tabela autoritativa no QuarantineLedgerStore: {0}"
    )]
    SecondaryIndexDrift(String),
}

/// Operação atômica de escrita ou transição no [`QuarantineLedgerStore`] para
/// persistência assíncrona com backpressure e coalescing em lote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineLedgerOp {
    Prepare {
        order: QuarantineOrderSnapshot,
        required_peer_hub_ids: Vec<String>,
        target_instance_id: Option<String>,
        now_unix: i64,
    },
    Transition {
        order_id: String,
        to_state: EffectLedgerState,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        receipt_digest: Option<String>,
        reason: Option<String>,
        now_unix: i64,
    },
    ReconciliationProgress {
        order_id: String,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        reason: String,
        now_unix: i64,
    },
}

/// Interface durável do coordenador para governar o ciclo de vida da quarentena L10
/// sobre a máquina de estados canônica [`EffectLedgerState`].
#[async_trait::async_trait]
pub trait QuarantineLedgerStore: Send + Sync {
    /// Registra uma nova ordem de quarentena no estado inicial `Prepare` antes de iniciar
    /// qualquer RPC de fan-out para peers.
    fn prepare(
        &self,
        order: QuarantineOrderSnapshot,
        required_peer_hub_ids: Vec<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        self.prepare_for_instance(order, required_peer_hub_ids, None, now_unix)
    }

    /// Registra uma nova ordem de quarentena no estado inicial `Prepare`, opcionalmente
    /// vinculada a um `target_instance_id` exato (validado e normalizado em UTF-8 NFC).
    fn prepare_for_instance(
        &self,
        order: QuarantineOrderSnapshot,
        required_peer_hub_ids: Vec<String>,
        target_instance_id: Option<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError>;

    /// Aplica uma transição validada `from -> to_state` (`Execute`, `Commit`,
    /// `ReconciliationRequired` ou `Compensate`) seguindo [`CANONICAL_EFFECT_TRANSITIONS`]
    /// e [`EffectLedgerTransitionRecord`] com persistência durável (`fsync`).
    #[allow(clippy::too_many_arguments)]
    fn transition(
        &self,
        order_id: &str,
        to_state: EffectLedgerState,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        receipt_digest: Option<String>,
        reason: Option<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError>;

    /// Atualiza o progresso parcial de peers confirmados enquanto a entrada permanece
    /// em `ReconciliationRequired` (exigindo ao menos um peer ainda pendente).
    fn record_reconciliation_progress(
        &self,
        order_id: &str,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        reason: String,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError>;

    /// Persiste um lote ordenado de operações de quarentena de forma assíncrona,
    /// com backpressure e coalescing opcional de registros de uma mesma ordem
    /// sem bloquear workers do runtime Tokio.
    async fn append_batch_async(
        &self,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let mut entries = Vec::with_capacity(ops.len());
        for op in ops {
            let entry = match op {
                QuarantineLedgerOp::Prepare {
                    order,
                    required_peer_hub_ids,
                    target_instance_id,
                    now_unix,
                } => self.prepare_for_instance(
                    order,
                    required_peer_hub_ids,
                    target_instance_id,
                    now_unix,
                )?,
                QuarantineLedgerOp::Transition {
                    order_id,
                    to_state,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    receipt_digest,
                    reason,
                    now_unix,
                } => self.transition(
                    &order_id,
                    to_state,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    receipt_digest,
                    reason,
                    now_unix,
                )?,
                QuarantineLedgerOp::ReconciliationProgress {
                    order_id,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    reason,
                    now_unix,
                } => self.record_reconciliation_progress(
                    &order_id,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    reason,
                    now_unix,
                )?,
            };
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Versão assíncrona de [`Self::prepare`] sem bloqueio de worker Tokio.
    async fn prepare_async(
        &self,
        order: QuarantineOrderSnapshot,
        required_peer_hub_ids: Vec<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results = self
            .append_batch_async(vec![QuarantineLedgerOp::Prepare {
                order,
                required_peer_hub_ids,
                target_instance_id: None,
                now_unix,
            }])
            .await?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence("lote vazio ao executar prepare_async".into())
        })
    }

    /// Versão assíncrona de [`Self::transition`] sem bloqueio de worker Tokio.
    #[allow(clippy::too_many_arguments)]
    async fn transition_async(
        &self,
        order_id: &str,
        to_state: EffectLedgerState,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        receipt_digest: Option<String>,
        reason: Option<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results = self
            .append_batch_async(vec![QuarantineLedgerOp::Transition {
                order_id: order_id.to_owned(),
                to_state,
                pending_peer_hub_ids,
                acked_peer_hub_ids,
                receipt_digest,
                reason,
                now_unix,
            }])
            .await?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence("lote vazio ao executar transition_async".into())
        })
    }

    /// Versão assíncrona de [`Self::record_reconciliation_progress`] sem bloqueio de worker Tokio.
    async fn record_reconciliation_progress_async(
        &self,
        order_id: &str,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        reason: String,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results = self
            .append_batch_async(vec![QuarantineLedgerOp::ReconciliationProgress {
                order_id: order_id.to_owned(),
                pending_peer_hub_ids,
                acked_peer_hub_ids,
                reason,
                now_unix,
            }])
            .await?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence(
                "lote vazio ao executar record_reconciliation_progress_async".into(),
            )
        })
    }

    /// Consulta a entrada atual de uma ordem específica pelo `order_id`.
    fn get(&self, order_id: &str) -> Result<Option<QuarantineLedgerEntry>, QuarantineLedgerError>;

    /// Lista todas as entradas persistidas no ledger em ordem determinística.
    fn list_entries(&self) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError>;

    /// Retorna todas as entradas que exigem reconciliação fail-closed
    /// (`ReconciliationRequired`, `Prepare` ou `Execute`).
    fn pending_reconciliation_entries(
        &self,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        Ok(self
            .list_entries()?
            .into_iter()
            .filter(QuarantineLedgerEntry::requires_reconciliation)
            .collect())
    }

    /// Retorna todas as entradas de quarentena ativas em `now_unix` vinculadas exatamente
    /// ao `instance_id` informado (após validação/normalização UTF-8 NFC), sem correspondência
    /// por substring.
    fn active_entries_for_instance(
        &self,
        instance_id: &str,
        now_unix: i64,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let normalized = normalize_target_instance_id(instance_id)?;
        Ok(self
            .list_entries()?
            .into_iter()
            .filter(|entry| {
                entry.target_instance_id.as_deref() == Some(normalized.as_str())
                    && entry.is_quarantine_active(now_unix)
            })
            .collect())
    }

    /// Retorna a entrada de quarentena ativa mais relevante em `now_unix`.
    ///
    /// Prioriza entradas pendentes de reconciliação (`ReconciliationRequired` / `Prepare` /
    /// `Execute`) em modo fail-closed antes de entradas `Commit` não expiradas.
    fn latest_active_entry(
        &self,
        now_unix: i64,
    ) -> Result<Option<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let entries = self.list_entries()?;
        if let Some(pending) = entries
            .iter()
            .filter(|entry| entry.requires_reconciliation())
            .max_by_key(|entry| (entry.updated_at_unix, entry.fence))
        {
            return Ok(Some(pending.clone()));
        }
        Ok(entries
            .into_iter()
            .filter(|entry| entry.is_quarantine_active(now_unix))
            .max_by_key(|entry| (entry.updated_at_unix, entry.fence)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_inner_probe_digest() {
        let op_id = "11".repeat(32);
        let receipt_digest = "aa".repeat(32);

        let invalid_digests = [
            "",
            "abc",
            &"AA".repeat(32),
            &"a".repeat(63),
            &"a".repeat(65),
            &"zz".repeat(32),
            " 111111111111111111111111111111111111111111111111111111111111111",
        ];

        for invalid in invalid_digests {
            let record = EffectLedgerTransitionRecord {
                fence: 2,
                from_state: EffectLedgerState::Execute,
                inner_probe_digest: Some(invalid.to_owned()),
                operation_id: op_id.clone(),
                reason: None,
                receipt_digest: Some(receipt_digest.clone()),
                schema_version: EFFECT_LEDGER_SCHEMA_VERSION.to_owned(),
                to_state: EffectLedgerState::Commit,
            };
            let err = record
                .validate()
                .expect_err("inner_probe_digest malformado deve ser rejeitado fail-closed");
            assert!(
                matches!(
                    err,
                    EffectLedgerError::InvalidField {
                        field: "inner_probe_digest",
                        ..
                    }
                ),
                "esperado InvalidField para inner_probe_digest, recebido: {err:?}"
            );

            let raw_json = format!(
                r#"{{"fence":2,"from_state":"Execute","inner_probe_digest":{},"operation_id":"{}","reason":null,"receipt_digest":"{}","schema_version":"{}","to_state":"Commit"}}"#,
                serde_json::to_string(invalid).expect("string JSON válida"),
                op_id,
                receipt_digest,
                EFFECT_LEDGER_SCHEMA_VERSION,
            );
            let parsed_err = parse_effect_ledger_transition_json(&raw_json)
                .expect_err("JSON com inner_probe_digest inválido deve ser rejeitado fail-closed");
            assert!(matches!(
                parsed_err,
                EffectLedgerError::InvalidField {
                    field: "inner_probe_digest",
                    ..
                }
            ));
        }

        // Quando require_inner_probing=true, Commit sem inner_probe_digest deve falhar fail-closed.
        let commit_without_probe = EffectLedgerTransitionRecord::new(
            op_id,
            EffectLedgerState::Execute,
            EffectLedgerState::Commit,
            2,
            Some(receipt_digest),
            None,
        )
        .expect("Commit legado sem require_inner_probing continua válido");
        let missing_err = commit_without_probe
            .validate_with_inner_probing(true)
            .expect_err("Commit sem inner_probe_digest deve falhar sob require_inner_probing=true");
        assert!(matches!(
            missing_err,
            EffectLedgerError::InvalidField {
                field: "inner_probe_digest",
                ..
            }
        ));
    }

    #[test]
    fn valid_inner_probe_digest_serializes_in_canonical_lexicographical_order() {
        let op_id = "11".repeat(32);
        let receipt_digest = "aa".repeat(32);
        let probe_digest = "bb".repeat(32);

        let record = EffectLedgerTransitionRecord::new(
            op_id.clone(),
            EffectLedgerState::Execute,
            EffectLedgerState::Commit,
            2,
            Some(receipt_digest.clone()),
            None,
        )
        .expect("Commit base válido")
        .with_inner_probe_digest(probe_digest.clone())
        .expect("inner_probe_digest válido");

        record
            .validate_with_inner_probing(true)
            .expect("Commit com inner_probe_digest válido deve ser aprovado sob INT-G1");

        let canonical = record
            .to_canonical_json()
            .expect("serialização canônica com inner_probe_digest");
        let expected_json = format!(
            r#"{{"fence":2,"from_state":"Execute","inner_probe_digest":"{probe_digest}","operation_id":"{op_id}","reason":null,"receipt_digest":"{receipt_digest}","schema_version":"arkhe.effect-ledger.v1","to_state":"Commit"}}"#
        );
        assert_eq!(canonical, expected_json);

        let roundtrip = parse_effect_ledger_transition_json(&canonical)
            .expect("roundtrip JSON com inner_probe_digest");
        assert_eq!(roundtrip, record);
    }

    #[test]
    fn target_instance_id_enforces_f01_non_empty_nfc_and_deny_unknown_fields() {
        for invalid in ["", "   ", "\t\n", "node\0-1", "node\n-1"] {
            let err = normalize_target_instance_id(invalid)
                .expect_err("target_instance_id vazio/whitespace/controle deve falhar fechado");
            assert!(matches!(
                err,
                EffectLedgerError::InvalidField {
                    field: "target_instance_id",
                    ..
                }
            ));
        }

        // NFD ("node-e\u{0301}") normaliza para NFC ("node-\u{00e9}") na fronteira.
        let nfd = "node-e\u{0301}";
        let nfc = "node-\u{00e9}";
        assert_eq!(normalize_target_instance_id(nfd).unwrap(), nfc);
        assert_eq!(
            normalize_target_instance_id("  node-10  ").unwrap(),
            "node-10"
        );
        assert!(validate_persisted_target_instance_id(nfc).is_ok());
        assert!(validate_persisted_target_instance_id(nfd).is_err());
        assert!(validate_persisted_target_instance_id(" node-10 ").is_err());

        let order_id = "q-contract-001".to_owned();
        let entry = QuarantineLedgerEntry {
            order_id: order_id.clone(),
            operation_id: quarantine_operation_id_hex(&order_id),
            state: EffectLedgerState::Prepare,
            fence: 1,
            pending_peer_hub_ids: vec![],
            acked_peer_hub_ids: vec![],
            order: QuarantineOrderSnapshot {
                protocol_version: "arkhe.federation.v1".into(),
                order_id,
                issuer_hub_id: "hub-primary".into(),
                region_id: "sa-east-1".into(),
                reason: "contract_test".into(),
                coherence_score_e6: 0,
                threshold_e6: 1_000_000,
                issued_at_unix: 1_760_000_000,
                expires_at_unix: 1_760_000_300,
                canonical_digest_hex: "aa".repeat(32),
                signer_public_key_hex: "bb".repeat(32),
                signature_hex: "cc".repeat(64),
                ood_hold_state: 2,
            },
            target_instance_id: Some("node-10".into()),
            receipt_digest: None,
            reason: None,
            updated_at_unix: 1_760_000_000,
        };

        let json = serde_json::to_string(&entry).expect("serialização de QuarantineLedgerEntry");
        assert!(json.contains("\"target_instance_id\":\"node-10\""));
        let decoded: QuarantineLedgerEntry =
            serde_json::from_str(&json).expect("roundtrip de QuarantineLedgerEntry");
        assert_eq!(decoded, entry);

        let mut legacy = entry.clone();
        legacy.target_instance_id = None;
        let legacy_json =
            serde_json::to_string(&legacy).expect("serialização sem target_instance_id");
        assert!(!legacy_json.contains("target_instance_id"));
        let decoded_legacy: QuarantineLedgerEntry =
            serde_json::from_str(&legacy_json).expect("desserialização retrocompatível");
        assert_eq!(decoded_legacy.target_instance_id, None);

        let mut tampered: serde_json::Value = serde_json::from_str(&json).unwrap();
        tampered
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".into(), serde_json::json!(1));
        assert!(
            serde_json::from_value::<QuarantineLedgerEntry>(tampered).is_err(),
            "deny_unknown_fields deve rejeitar campo desconhecido"
        );
    }
}
