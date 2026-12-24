//! Contratos de exportação e validação determinística dos formatos de grafos
//! integrados ao Evidence Graph (`WormGraph`, F0.4):
//! - `.og` (ObjectGraph sobre Markdown com frontmatter e referências determinísticas)
//! - `.graphml` (GraphML XML determinístico com proteção fail-closed contra XXE)
//! - `.dot` (Graphviz DOT determinístico com escape seguro)
//! - `.gai` (Graph AI JSON canônico com round-trip e integridade referencial)

use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Versão canônica do schema ObjectGraph Markdown (`.og`).
pub const EXPORT_SCHEMA_VERSION_OG: &str = "arkhe-og-v1";

/// Versão canônica do schema GraphML XML (`.graphml`).
pub const EXPORT_SCHEMA_VERSION_GRAPHML: &str = "arkhe-graphml-v1";

/// Versão canônica do schema Graphviz DOT (`.dot`).
pub const EXPORT_SCHEMA_VERSION_DOT: &str = "arkhe-dot-v1";

/// Versão canônica do schema Graph AI (`.gai`).
pub const EXPORT_SCHEMA_VERSION_GAI: &str = "arkhe-gai-v1";

/// Separador de domínio BLAKE3 para digest de artefatos exportados.
pub const EXPORT_ARTIFACT_DOMAIN: &[u8] = b"AKG:WORMGRAPH:EXPORT:ARTIFACT:v1\0";

/// Separador de domínio BLAKE3 para digest estrutural de snapshot do grafo.
pub const EXPORT_SNAPSHOT_DOMAIN: &[u8] = b"AKG:WORMGRAPH:EXPORT:SNAPSHOT:v1\0";

/// Separador de domínio BLAKE3 para digest de integridade de documentos `.gai`.
pub const EXPORT_GAI_INTEGRITY_DOMAIN: &[u8] = b"AKG:WORMGRAPH:EXPORT:GAI:v1\0";

/// Limite máximo fail-closed (16 MiB) de payload aceito pelos validadores.
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// Relação causal canônica entre envelopes de evidência no `WormGraph`.
pub const CAUSAL_PARENT_RELATION: &str = "causal_parent";

/// Formatos de exportação e validação suportados pelo Evidence Graph (F0.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GraphExportFormat {
    /// ObjectGraph sobre Markdown (`.og`).
    Og,
    /// GraphML XML (`.graphml`).
    GraphMl,
    /// Graphviz DOT (`.dot`).
    Dot,
    /// Graph AI JSON canônico (`.gai`).
    Gai,
}

impl GraphExportFormat {
    /// Retorna a extensão de arquivo canônica do formato.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Og => ".og",
            Self::GraphMl => ".graphml",
            Self::Dot => ".dot",
            Self::Gai => ".gai",
        }
    }

    /// Retorna o identificador de versão de schema canônico do formato.
    pub const fn schema_version(self) -> &'static str {
        match self {
            Self::Og => EXPORT_SCHEMA_VERSION_OG,
            Self::GraphMl => EXPORT_SCHEMA_VERSION_GRAPHML,
            Self::Dot => EXPORT_SCHEMA_VERSION_DOT,
            Self::Gai => EXPORT_SCHEMA_VERSION_GAI,
        }
    }

    /// Retorna o media type canônico do formato.
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Og => "text/markdown; charset=utf-8",
            Self::GraphMl => "application/graphml+xml; charset=utf-8",
            Self::Dot => "text/vnd.graphviz; charset=utf-8",
            Self::Gai => "application/vnd.arkhe.gai+json; charset=utf-8",
        }
    }
}

impl fmt::Display for GraphExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.extension())
    }
}

/// Erros tipados fail-closed de exportação, validação e round-trip do Evidence Graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphExportError {
    /// O grafo não contém nós de evidência admitidos.
    EmptyGraph,
    /// O payload excede o teto máximo permitido (`MAX_EXPORT_BYTES`).
    PayloadTooLarge { size: usize, max: usize },
    /// Um campo de digest hexadecimal é inválido ou zerado.
    InvalidDigest { field: String, value: String },
    /// O `record_hash` declarado diverge do digest BLAKE3 canônico do envelope.
    EnvelopeDigestMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    /// Um nó referencia um pai causal ausente do grafo.
    MissingCausalParent { node: Digest32, parent: Digest32 },
    /// Nó duplicado detectado no grafo ou no payload.
    DuplicateNode { node: Digest32 },
    /// Aresta duplicada detectada no grafo ou no payload.
    DuplicateEdge { from: Digest32, to: Digest32 },
    /// Auto-laço causal detectado (`from == to`).
    SelfLoop { node: Digest32 },
    /// Metadados do acumulador MMR inconsistentes ou ausentes.
    MmrMetadataMismatch { detail: String },
    /// Construção XML proibida detectada (XXE, DOCTYPE, ENTITY, esquema externo, CDATA ou PI).
    UnsafeXmlConstruct { construct: String },
    /// Construção Graphviz DOT insegura ou tentativa de injeção detectada.
    UnsafeDotInput { detail: String },
    /// Estrutura malformada para o formato especificado.
    MalformedFormat {
        format: GraphExportFormat,
        detail: String,
    },
    /// Versão de schema incompatível com o contrato do formato.
    SchemaVersionMismatch {
        format: GraphExportFormat,
        expected: String,
        actual: String,
    },
    /// Violação de integridade referencial entre nós, arestas e evidências.
    ReferentialIntegrityViolation { detail: String },
    /// Violação de determinismo ou digest de integridade adulterado.
    IntegrityDigestMismatch {
        format: GraphExportFormat,
        expected: Digest32,
        actual: Digest32,
    },
}

impl fmt::Display for GraphExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyGraph => write!(f, "grafo de evidências vazio não pode ser exportado"),
            Self::PayloadTooLarge { size, max } => {
                write!(
                    f,
                    "payload excede o limite fail-closed ({size} > {max} bytes)"
                )
            }
            Self::InvalidDigest { field, value } => {
                write!(f, "digest inválido no campo `{field}`: `{value}`")
            }
            Self::EnvelopeDigestMismatch { expected, actual } => write!(
                f,
                "divergência de record_hash canônico: esperado {}, obtido {}",
                expected.to_hex(),
                actual.to_hex()
            ),
            Self::MissingCausalParent { node, parent } => write!(
                f,
                "nó {} referencia pai causal ausente {}",
                node.to_hex(),
                parent.to_hex()
            ),
            Self::DuplicateNode { node } => write!(f, "nó duplicado: {}", node.to_hex()),
            Self::DuplicateEdge { from, to } => {
                write!(f, "aresta duplicada: {} -> {}", from.to_hex(), to.to_hex())
            }
            Self::SelfLoop { node } => {
                write!(f, "auto-laço causal proibido no nó {}", node.to_hex())
            }
            Self::MmrMetadataMismatch { detail } => {
                write!(f, "metadados MMR inconsistentes: {detail}")
            }
            Self::UnsafeXmlConstruct { construct } => {
                write!(
                    f,
                    "construção XML insegura rejeitada (fail-closed): {construct}"
                )
            }
            Self::UnsafeDotInput { detail } => {
                write!(
                    f,
                    "entrada Graphviz DOT insegura rejeitada (fail-closed): {detail}"
                )
            }
            Self::MalformedFormat { format, detail } => {
                write!(f, "formato {format} malformado: {detail}")
            }
            Self::SchemaVersionMismatch {
                format,
                expected,
                actual,
            } => write!(
                f,
                "schema incompatível para {format}: esperado `{expected}`, obtido `{actual}`"
            ),
            Self::ReferentialIntegrityViolation { detail } => {
                write!(f, "violação de integridade referencial: {detail}")
            }
            Self::IntegrityDigestMismatch {
                format,
                expected,
                actual,
            } => write!(
                f,
                "digest de integridade divergente em {format}: esperado {}, obtido {}",
                expected.to_hex(),
                actual.to_hex()
            ),
        }
    }
}

impl std::error::Error for GraphExportError {}

/// Nó canônico de evidência extraído do `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGraphNode {
    pub record_hash: Digest32,
    pub kind: String,
    pub subject: Digest32,
    pub payload_digest: Digest32,
    pub policy_digest: Option<Digest32>,
    /// Ordem exata dos pais causais no `EvidenceEnvelope` (preserva recomputação do BLAKE3).
    pub causal_parents: Vec<Digest32>,
    pub leaf_index: u64,
    pub onchain_tx_hash: Option<String>,
    pub onchain_block_number: Option<u64>,
}

/// Aresta causal direcionada entre dois envelopes admitidos no `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGraphEdge {
    pub from: Digest32,
    pub to: Digest32,
    pub relation: String,
}

/// Snapshot determinístico e verificável do Evidence Graph (`WormGraph`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGraphSnapshot {
    pub mmr_root: Digest32,
    pub mmr_leaf_count: u64,
    pub nodes: Vec<EvidenceGraphNode>,
    pub edges: Vec<EvidenceGraphEdge>,
}

/// Artefato determinístico produzido por um exportador de formato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportArtifact {
    pub format: GraphExportFormat,
    pub schema_version: String,
    pub content: String,
    pub content_digest: Digest32,
    pub mmr_root: Digest32,
    pub node_count: usize,
    pub edge_count: usize,
}

/// Relatório emitido por um validador fail-closed ao verificar um artefato exportado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationReport {
    pub format: GraphExportFormat,
    pub schema_version: String,
    pub content_digest: Digest32,
    pub mmr_root: Digest32,
    pub node_count: usize,
    pub edge_count: usize,
    pub verified_referential_integrity: bool,
}

/// Nó serializado no contrato `.gai` (Graph AI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GaiNode {
    pub id: String,
    pub kind: String,
    pub evidence_id: String,
    pub leaf_index: u64,
}

/// Aresta serializada no contrato `.gai` (Graph AI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GaiEdge {
    pub from: String,
    pub to: String,
    pub relation: String,
}

/// Registro de evidência vinculado ao Evidence Graph (F0.4) no contrato `.gai`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GaiEvidenceRef {
    pub evidence_id: String,
    pub record_hash: String,
    pub kind: String,
    pub subject: String,
    pub payload_digest: String,
    pub policy_digest: Option<String>,
    pub causal_parents: Vec<String>,
    pub onchain_tx_hash: Option<String>,
    pub onchain_block_number: Option<u64>,
}

/// Documento canônico `.gai` (Graph AI) com integridade referencial 3-vias (`nodes`, `edges`, `evidences`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GaiDocument {
    pub schema: String,
    pub graph_id: String,
    pub mmr_root: String,
    pub mmr_leaf_count: u64,
    pub nodes: Vec<GaiNode>,
    pub edges: Vec<GaiEdge>,
    pub evidences: Vec<GaiEvidenceRef>,
    pub integrity_digest: String,
}

/// Contrato de exportação determinística a partir de um `EvidenceGraphSnapshot`.
pub trait EvidenceGraphExporter {
    /// Formato produzido por este exportador.
    fn format(&self) -> GraphExportFormat;

    /// Exporta o snapshot de forma determinística após validar sua integridade.
    fn export(&self, snapshot: &EvidenceGraphSnapshot) -> Result<ExportArtifact, GraphExportError>;
}

/// Contrato de validação fail-closed para artefatos exportados do Evidence Graph.
pub trait EvidenceGraphValidator {
    /// Formato validado por este validador.
    fn format(&self) -> GraphExportFormat;

    /// Valida sintaxe, segurança (fail-closed) e integridade referencial do artefato.
    fn validate(&self, payload: &str) -> Result<ValidationReport, GraphExportError>;
}

/// Contrato de round-trip completo entre artefato serializado e `EvidenceGraphSnapshot`.
pub trait EvidenceGraphRoundTrip: EvidenceGraphExporter + EvidenceGraphValidator {
    /// Reconstrói o `EvidenceGraphSnapshot` validado a partir do artefato serializado.
    fn decode_snapshot(&self, payload: &str) -> Result<EvidenceGraphSnapshot, GraphExportError>;
}

/// Exportador e validador canônico do formato `.og` (ObjectGraph sobre Markdown).
#[derive(Debug, Clone, Copy, Default)]
pub struct OgFormat;

/// Exportador e validador canônico do formato `.graphml` (GraphML XML fail-closed).
#[derive(Debug, Clone, Copy, Default)]
pub struct GraphMlFormat;

/// Exportador e validador canônico do formato `.dot` (Graphviz DOT com escape seguro).
#[derive(Debug, Clone, Copy, Default)]
pub struct DotFormat;

/// Exportador, validador e decodificador round-trip canônico do formato `.gai` (Graph AI).
#[derive(Debug, Clone, Copy, Default)]
pub struct GaiFormat;
