//! Contratos explícitos de governança LGPD para retenção de chunks, eliminação lógica
//! (tombstones conforme LGPD art. 18, VI) e política de redação determinística de PII brasileira.

/// Metadados explícitos de ciclo de vida e base legal LGPD associados a um chunk/documento RAG.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChunkRetentionMetadata {
    /// Instante limite de retenção em milissegundos desde a época Unix.
    /// Quando `Some(ts)`, o chunk é excluído em modo fail-closed para qualquer `now_ms >= ts`.
    pub expires_at_ms: Option<u64>,
    /// Base legal LGPD que autoriza o tratamento do chunk (ex.: `"consentimento"`, `"execucao_contrato"`).
    pub legal_basis: Option<String>,
    /// Identificador lógico do titular dos dados pessoais para eliminação imediata (LGPD art. 18, VI).
    pub subject_id: Option<String>,
}

/// Contrato de armazenamento de tombstones para eliminação lógica imediata por documento ou titular
/// (LGPD art. 18, VI).
pub trait LgpdTombstoneStore: Send + Sync {
    /// Marca um documento específico (`doc_id`) para eliminação lógica imediata.
    fn tombstone_document(&mut self, doc_id: &str);

    /// Marca todos os documentos vinculados a um titular (`subject_id`) para eliminação lógica imediata.
    fn tombstone_subject(&mut self, subject_id: &str);

    /// Indica se `doc_id` foi marcado com tombstone.
    fn is_document_tombstoned(&self, doc_id: &str) -> bool;

    /// Indica se `subject_id` foi marcado com tombstone.
    fn is_subject_tombstoned(&self, subject_id: &str) -> bool;

    /// Verifica em modo fail-closed se o documento ou seu titular possui tombstone ativo.
    fn is_tombstoned(&self, doc_id: &str, subject_id: Option<&str>) -> bool;
}

/// Política determinística de redação de PII brasileira aplicada na admissão de documentos RAG.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PiiRedactionPolicy {
    /// Redige CPFs brasileiros (`NNN.NNN.NNN-NN` e sequências válidas de 11 dígitos).
    pub redact_cpf: bool,
    /// Redige CNPJs brasileiros (`NN.NNN.NNN/NNNN-NN`).
    pub redact_cnpj: bool,
    /// Redige endereços de e-mail.
    pub redact_email: bool,
    /// Redige números de telefone brasileiros (com DDD / `+55`).
    pub redact_phone: bool,
}

impl Default for PiiRedactionPolicy {
    fn default() -> Self {
        Self {
            redact_cpf: true,
            redact_cnpj: true,
            redact_email: true,
            redact_phone: true,
        }
    }
}

/// Recibo determinístico com as contagens de ocorrências de PII redigidas na admissão.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PiiRedactionReceipt {
    pub cpf_redacted: usize,
    pub cnpj_redacted: usize,
    pub email_redacted: usize,
    pub phone_redacted: usize,
}

/// Contrato de sanitização determinística de PII brasileira em texto de documento RAG.
pub trait PiiSanitizer: Send + Sync {
    /// Sanitiza `input` substituindo PII conforme a política ativa e retorna o texto redigido
    /// acompanhado do recibo estruturado [`PiiRedactionReceipt`].
    fn redact_text(&self, input: &str) -> (String, PiiRedactionReceipt);
}
