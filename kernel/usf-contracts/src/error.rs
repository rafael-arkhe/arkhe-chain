//! Erros fail-closed dos contratos normativos F1 da Universal Systems Foundry (USF).

use thiserror::Error;

/// Erros determinísticos e fail-closed na validação, desserialização e canonicalização F1.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UsfContractError {
    /// Entrada JSON vazia ou composta apenas por espaços em branco.
    #[error("entrada JSON vazia não é permitida sob USF-CANON-1")]
    EmptyInput,

    /// Presença de BOM UTF-8 (`\u{FEFF}`), proibido em `USF-CANON-1`.
    #[error("BOM UTF-8 é proibido sob USF-CANON-1")]
    Utf8BomForbidden,

    /// Erro de sintaxe JSON ou violação de esquema (incluindo campo desconhecido).
    #[error("falha de sintaxe ou esquema JSON: {0}")]
    JsonSyntax(String),

    /// Chave duplicada detectada no mesmo objeto JSON antes da construção semântica.
    #[error("chave JSON duplicada detectada em '{path}': '{key}'")]
    DuplicateJsonKey { path: String, key: String },

    /// String não está em forma normal Unicode NFC (rejeitada sem normalização silenciosa).
    #[error("string fora de Unicode NFC rejeitada em '{path}'")]
    NonNfcString { path: String },

    /// Número de ponto flutuante em campo sensível sob `USF-CANON-1`.
    #[error("número de ponto flutuante proibido sob USF-CANON-1 em '{path}'")]
    ForbiddenFloat { path: String },

    /// Inteiro fora do intervalo seguro interoperável JSON `-(2^53 - 1)..=(2^53 - 1)`.
    #[error("inteiro fora do intervalo seguro JSON (±(2^53-1)) em '{path}': {value}")]
    UnsafeInteger { path: String, value: String },

    /// Versão de esquema incompatível ou não suportada.
    #[error("versão de esquema inválida: esperado '{expected}', recebido '{actual}'")]
    InvalidSchemaVersion { expected: String, actual: String },

    /// Identificador de componente inválido ou ausente.
    #[error("component_id inválido: '{0}'")]
    InvalidComponentId(String),

    /// Domínio de confiança (`trust_domain`) inválido.
    #[error("trust_domain inválido: '{0}'")]
    InvalidTrustDomain(String),

    /// Identificador de principal inválido segundo `usf://<trust-domain>/<principal-type>/<principal-id>`.
    #[error("principal_id inválido: '{0}'")]
    InvalidPrincipalId(String),

    /// Principal do tipo `COMPONENT` não corresponde ao `component_id` esperado (`ADR-XCF-001`).
    #[error(
        "vínculo principal/componente inconsistente: principal '{principal_id}' não corresponde a '{component_id}'"
    )]
    PrincipalComponentMismatch {
        principal_id: String,
        component_id: String,
    },

    /// Identificador de artefato inválido.
    #[error("artifact_id inválido: '{0}'")]
    InvalidArtifactId(String),

    /// Campo de digest SHA-256 inválido (esperados exatamente 64 caracteres hexadecimais minúsculos).
    #[error("digest SHA-256 inválido no campo '{field}': '{value}'")]
    InvalidDigest { field: String, value: String },

    /// Campo textual obrigatório vazio.
    #[error("campo obrigatório vazio: '{field}'")]
    EmptyRequiredField { field: String },

    /// Capacidade inválida, duplicada ou fora de ordem canônica.
    #[error("lista de capabilities inválida: {0}")]
    InvalidCapabilities(String),

    /// Transição proibida na máquina de estados de ciclo de vida do componente (`UCC §7.2`).
    #[error("transição de ciclo de vida proibida: {from} -> {to}")]
    InvalidLifecycleTransition { from: String, to: String },

    /// Transição proibida na máquina de estados de observação da execução (`ADR-XCF-002`).
    #[error("transição de estado de observação proibida: {from} -> {to}")]
    InvalidObservationTransition { from: String, to: String },

    /// Tentativa de emitir evidência positiva (`PASS`) em estado de observação indeterminado (`ADR-XCF-002`).
    #[error(
        "evidência positiva de conclusão proibida quando o estado de observação é '{observation_state}'"
    )]
    PositiveEvidenceForbidden { observation_state: String },

    /// Executor tentou atuar como seu próprio verificador independente (`XCI-08`).
    #[error(
        "violação de independência (XCI-08): executor '{principal_id}' não pode atuar como próprio verificador independente"
    )]
    SelfVerificationForbidden { principal_id: String },

    /// Alvo ou origem de dependência não registrado no catálogo (`XCT-DEP-001`).
    #[error("componente desconhecido no grafo de dependências: '{component_id}'")]
    UnknownDependencyComponent { component_id: String },

    /// Dependência sem restrição de versão explícita (`XCT-DEP-002`).
    #[error("dependência '{source_id}' -> '{target_id}' sem version_constraint explícita")]
    MissingDependencyVersion {
        source_id: String,
        target_id: String,
    },

    /// Ciclo em `BUILD_DEPENDENCY` sem referência explícita de perfil de bootstrap (`ADR-XCF-004` / `ADR-XCF-009`).
    #[error(
        "ciclo de build proibido sem perfil de bootstrap explícito envolvendo '{component_id}'"
    )]
    BuildDependencyCycle { component_id: String },

    /// Erro interno durante a serialização JCS (RFC 8785).
    #[error("falha na canonicalização JCS (RFC 8785): {0}")]
    Canonicalization(String),
}
