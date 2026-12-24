//! Contratos de exportação e validação determinística dos formatos de grafos
//! integrados ao Evidence Graph (`WormGraph`, F0.4):
//! - `.og` (ObjectGraph sobre Markdown com frontmatter e referências determinísticas)
//! - `.graphml` (GraphML XML determinístico com proteção fail-closed contra XXE)
//! - `.dot` (Graphviz DOT determinístico com escape seguro)
//! - `.gai` (Graph AI JSON canônico com round-trip e integridade referencial)

use crate::WormGraph;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    Digest32,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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

/// Despacha a exportação determinística de um snapshot para o formato selecionado.
pub fn export_snapshot_as(
    snapshot: &EvidenceGraphSnapshot,
    format: GraphExportFormat,
) -> Result<ExportArtifact, GraphExportError> {
    match format {
        GraphExportFormat::Og => OgFormat.export(snapshot),
        GraphExportFormat::GraphMl => GraphMlFormat.export(snapshot),
        GraphExportFormat::Dot => DotFormat.export(snapshot),
        GraphExportFormat::Gai => GaiFormat.export(snapshot),
    }
}

/// Despacha a validação fail-closed de um artefato exportado para o formato selecionado.
pub fn validate_export_payload(
    format: GraphExportFormat,
    payload: &str,
) -> Result<ValidationReport, GraphExportError> {
    match format {
        GraphExportFormat::Og => OgFormat.validate(payload),
        GraphExportFormat::GraphMl => GraphMlFormat.validate(payload),
        GraphExportFormat::Dot => DotFormat.validate(payload),
        GraphExportFormat::Gai => GaiFormat.validate(payload),
    }
}

/// Computa o digest BLAKE3 canônico de um artefato exportado.
pub fn compute_artifact_digest(format: GraphExportFormat, content: &str) -> Digest32 {
    let ext = format.extension().as_bytes();
    let mut buf = Vec::with_capacity(8 + ext.len() + 8 + content.len());
    buf.extend_from_slice(&(ext.len() as u64).to_le_bytes());
    buf.extend_from_slice(ext);
    buf.extend_from_slice(&(content.len() as u64).to_le_bytes());
    buf.extend_from_slice(content.as_bytes());
    Digest32::blake3(EXPORT_ARTIFACT_DOMAIN, &buf)
}

fn check_payload_size(payload: &str) -> Result<(), GraphExportError> {
    if payload.len() > MAX_EXPORT_BYTES {
        return Err(GraphExportError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_EXPORT_BYTES,
        });
    }
    Ok(())
}

fn parse_digest32(field: &str, value: &str) -> Result<Digest32, GraphExportError> {
    let trimmed = value.trim();
    if trimmed.len() != 64 {
        return Err(GraphExportError::InvalidDigest {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    // Exige hexadecimal canônico em minúsculas para preservar determinismo estrito.
    if !trimmed
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(GraphExportError::InvalidDigest {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    Digest32::from_hex(trimmed).map_err(|_| GraphExportError::InvalidDigest {
        field: field.to_string(),
        value: value.to_string(),
    })
}

fn parse_nonzero_digest32(field: &str, value: &str) -> Result<Digest32, GraphExportError> {
    let digest = parse_digest32(field, value)?;
    if digest == Digest32::ZERO {
        return Err(GraphExportError::InvalidDigest {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    Ok(digest)
}

impl EvidenceGraphNode {
    /// Converte este nó em `EvidenceEnvelope` canônico para verificação de digest no `WormGraph`.
    pub fn to_envelope(&self) -> EvidenceEnvelope {
        EvidenceEnvelope {
            record_hash: self.record_hash,
            kind: self.kind.clone(),
            subject: self.subject,
            payload_digest: self.payload_digest,
            policy_digest: self.policy_digest,
            causal_parents: self.causal_parents.clone(),
        }
    }
}

impl EvidenceGraphSnapshot {
    /// Constrói um snapshot determinístico e íntegro a partir do estado atual do `WormGraph`.
    pub async fn from_wormgraph(graph: &WormGraph) -> Result<Self, GraphExportError> {
        let records = graph.records.read().await;
        let leaf_indices = graph.leaf_indices.read().await;
        let onchain_anchors = graph.onchain_anchors.read().await;
        let mmr = graph.mmr.read().await;

        let mmr_leaf_count = mmr.len() as u64;
        let mmr_root = Digest32(mmr.root());

        if records.is_empty() {
            return Err(GraphExportError::EmptyGraph);
        }

        let mut nodes = Vec::with_capacity(records.len());
        let mut edges = Vec::new();

        for (hash, env) in records.iter() {
            let leaf_index =
                *leaf_indices
                    .get(hash)
                    .ok_or_else(|| GraphExportError::MmrMetadataMismatch {
                        detail: format!("folha ausente no índice MMR para {}", hash.to_hex()),
                    })? as u64;
            let anchor = onchain_anchors.get(hash);
            nodes.push(EvidenceGraphNode {
                record_hash: env.record_hash,
                kind: env.kind.clone(),
                subject: env.subject,
                payload_digest: env.payload_digest,
                policy_digest: env.policy_digest,
                causal_parents: env.causal_parents.clone(),
                leaf_index,
                onchain_tx_hash: anchor.map(|a| a.evm_tx_hash.clone()),
                onchain_block_number: anchor.and_then(|a| a.evm_block_number),
            });
            for &parent in &env.causal_parents {
                edges.push(EvidenceGraphEdge {
                    from: parent,
                    to: env.record_hash,
                    relation: CAUSAL_PARENT_RELATION.to_string(),
                });
            }
        }

        drop(mmr);
        drop(onchain_anchors);
        drop(leaf_indices);
        drop(records);

        nodes.sort_by_key(|n| n.record_hash);
        edges.sort();

        let snapshot = Self {
            mmr_root,
            mmr_leaf_count,
            nodes,
            edges,
        };
        snapshot.verify_integrity()?;
        Ok(snapshot)
    }

    /// Valida em modo fail-closed toda a integridade criptográfica e referencial do snapshot.
    pub fn verify_integrity(&self) -> Result<(), GraphExportError> {
        if self.nodes.is_empty() {
            return Err(GraphExportError::EmptyGraph);
        }
        if self.mmr_root == Digest32::ZERO {
            return Err(GraphExportError::MmrMetadataMismatch {
                detail: "mmr_root não pode ser zero".to_string(),
            });
        }
        if self.mmr_leaf_count != self.nodes.len() as u64 {
            return Err(GraphExportError::MmrMetadataMismatch {
                detail: format!(
                    "mmr_leaf_count ({}) diverge da quantidade de nós ({})",
                    self.mmr_leaf_count,
                    self.nodes.len()
                ),
            });
        }

        let mut node_hashes: HashSet<Digest32> = HashSet::with_capacity(self.nodes.len());
        let mut seen_leaf_indices: HashSet<u64> = HashSet::with_capacity(self.nodes.len());
        for node in &self.nodes {
            if node.record_hash == Digest32::ZERO {
                return Err(GraphExportError::InvalidDigest {
                    field: "record_hash".to_string(),
                    value: node.record_hash.to_hex(),
                });
            }
            if node.payload_digest == Digest32::ZERO {
                return Err(GraphExportError::InvalidDigest {
                    field: "payload_digest".to_string(),
                    value: node.payload_digest.to_hex(),
                });
            }
            if node.kind.trim().is_empty() {
                return Err(GraphExportError::ReferentialIntegrityViolation {
                    detail: format!("kind vazio no nó {}", node.record_hash.to_hex()),
                });
            }
            if !node_hashes.insert(node.record_hash) {
                return Err(GraphExportError::DuplicateNode {
                    node: node.record_hash,
                });
            }
            if node.leaf_index >= self.mmr_leaf_count || !seen_leaf_indices.insert(node.leaf_index)
            {
                return Err(GraphExportError::MmrMetadataMismatch {
                    detail: format!(
                        "leaf_index {} inválido ou duplicado para mmr_leaf_count={}",
                        node.leaf_index, self.mmr_leaf_count
                    ),
                });
            }
            let expected = WormGraph::compute_record_hash(&node.to_envelope());
            if expected != node.record_hash {
                return Err(GraphExportError::EnvelopeDigestMismatch {
                    expected,
                    actual: node.record_hash,
                });
            }
        }

        let mut expected_edges: BTreeSet<(Digest32, Digest32, String)> = BTreeSet::new();
        for node in &self.nodes {
            let mut seen_parents = HashSet::with_capacity(node.causal_parents.len());
            for &parent in &node.causal_parents {
                if parent == Digest32::ZERO {
                    return Err(GraphExportError::InvalidDigest {
                        field: "causal_parents".to_string(),
                        value: parent.to_hex(),
                    });
                }
                if parent == node.record_hash {
                    return Err(GraphExportError::SelfLoop {
                        node: node.record_hash,
                    });
                }
                if !seen_parents.insert(parent) {
                    return Err(GraphExportError::DuplicateEdge {
                        from: parent,
                        to: node.record_hash,
                    });
                }
                if !node_hashes.contains(&parent) {
                    return Err(GraphExportError::MissingCausalParent {
                        node: node.record_hash,
                        parent,
                    });
                }
                expected_edges.insert((
                    parent,
                    node.record_hash,
                    CAUSAL_PARENT_RELATION.to_string(),
                ));
            }
        }

        let mut actual_edges: BTreeSet<(Digest32, Digest32, String)> = BTreeSet::new();
        for edge in &self.edges {
            if edge.from == edge.to {
                return Err(GraphExportError::SelfLoop { node: edge.from });
            }
            if !node_hashes.contains(&edge.from) || !node_hashes.contains(&edge.to) {
                return Err(GraphExportError::ReferentialIntegrityViolation {
                    detail: format!(
                        "aresta {} -> {} referencia nó inexistente",
                        edge.from.to_hex(),
                        edge.to.to_hex()
                    ),
                });
            }
            if edge.relation != CAUSAL_PARENT_RELATION {
                return Err(GraphExportError::ReferentialIntegrityViolation {
                    detail: format!("relação de aresta não suportada: `{}`", edge.relation),
                });
            }
            let key = (edge.from, edge.to, edge.relation.clone());
            if !actual_edges.insert(key) {
                return Err(GraphExportError::DuplicateEdge {
                    from: edge.from,
                    to: edge.to,
                });
            }
        }

        if expected_edges != actual_edges {
            return Err(GraphExportError::ReferentialIntegrityViolation {
                detail: format!(
                    "conjunto de arestas ({}) diverge das dependências causais declaradas pelos nós ({})",
                    actual_edges.len(),
                    expected_edges.len()
                ),
            });
        }

        Ok(())
    }

    /// Retorna uma cópia canonicamente ordenada do snapshot (nós por `record_hash`, arestas por `(from, to, relation)`).
    pub fn canonicalized(&self) -> Result<Self, GraphExportError> {
        self.verify_integrity()?;
        let mut nodes = self.nodes.clone();
        nodes.sort_by_key(|n| n.record_hash);
        let mut edges = self.edges.clone();
        edges.sort();
        Ok(Self {
            mmr_root: self.mmr_root,
            mmr_leaf_count: self.mmr_leaf_count,
            nodes,
            edges,
        })
    }

    /// Computa o digest estrutural determinístico (BLAKE3) do snapshot canônico.
    pub fn canonical_digest(&self) -> Result<Digest32, GraphExportError> {
        let canonical = self.canonicalized()?;
        let mut buf = Vec::new();
        buf.extend_from_slice(&canonical.mmr_root.0);
        buf.extend_from_slice(&canonical.mmr_leaf_count.to_le_bytes());
        buf.extend_from_slice(&(canonical.nodes.len() as u64).to_le_bytes());
        for node in &canonical.nodes {
            buf.extend_from_slice(&node.record_hash.0);
            buf.extend_from_slice(&(node.kind.len() as u64).to_le_bytes());
            buf.extend_from_slice(node.kind.as_bytes());
            buf.extend_from_slice(&node.subject.0);
            buf.extend_from_slice(&node.payload_digest.0);
            match node.policy_digest {
                Some(p) => {
                    buf.push(1);
                    buf.extend_from_slice(&p.0);
                }
                None => buf.push(0),
            }
            buf.extend_from_slice(&node.leaf_index.to_le_bytes());
            buf.extend_from_slice(&(node.causal_parents.len() as u64).to_le_bytes());
            for parent in &node.causal_parents {
                buf.extend_from_slice(&parent.0);
            }
        }
        buf.extend_from_slice(&(canonical.edges.len() as u64).to_le_bytes());
        for edge in &canonical.edges {
            buf.extend_from_slice(&edge.from.0);
            buf.extend_from_slice(&edge.to.0);
            buf.extend_from_slice(&(edge.relation.len() as u64).to_le_bytes());
            buf.extend_from_slice(edge.relation.as_bytes());
        }
        Ok(Digest32::blake3(EXPORT_SNAPSHOT_DOMAIN, &buf))
    }
}

// ---------------------------------------------------------------------------
// 1. Formato `.og` — ObjectGraph sobre Markdown com frontmatter e referências
// ---------------------------------------------------------------------------

fn escape_og_inline(value: &str) -> Result<String, GraphExportError> {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '`' => out.push_str("\\`"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                return Err(GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: format!("caractere de controle proibido U+{:04X}", c as u32),
                });
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

fn unescape_og_inline(value: &str) -> Result<String, GraphExportError> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('`') => out.push('`'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                _ => {
                    return Err(GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Og,
                        detail: "sequência de escape inválida em campo inline .og".to_string(),
                    });
                }
            }
        } else if (ch as u32) < 0x20 || ch == '\x7f' {
            return Err(GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "caractere de controle proibido em .og".to_string(),
            });
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn strip_og_backticks<'a>(raw: &'a str, field: &str) -> Result<&'a str, GraphExportError> {
    raw.strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .ok_or_else(|| GraphExportError::MalformedFormat {
            format: GraphExportFormat::Og,
            detail: format!("campo `{field}` deve estar delimitado por crases"),
        })
}

fn parse_og_object_ref(token: &str) -> Result<Digest32, GraphExportError> {
    let inner = token
        .trim()
        .strip_prefix("[[object:")
        .and_then(|s| s.strip_suffix("]]"))
        .ok_or_else(|| GraphExportError::MalformedFormat {
            format: GraphExportFormat::Og,
            detail: format!("referência ObjectGraph inválida: `{token}`"),
        })?;
    parse_nonzero_digest32("object_ref", inner)
}

impl EvidenceGraphExporter for OgFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::Og
    }

    fn export(&self, snapshot: &EvidenceGraphSnapshot) -> Result<ExportArtifact, GraphExportError> {
        let canonical = snapshot.canonicalized()?;
        let graph_digest = canonical.canonical_digest()?;

        let mut out = String::new();
        out.push_str("---\n");
        out.push_str(&format!("schema: {EXPORT_SCHEMA_VERSION_OG}\n"));
        out.push_str(&format!("mmr_root: {}\n", canonical.mmr_root.to_hex()));
        out.push_str(&format!("mmr_leaf_count: {}\n", canonical.mmr_leaf_count));
        out.push_str(&format!("node_count: {}\n", canonical.nodes.len()));
        out.push_str(&format!("edge_count: {}\n", canonical.edges.len()));
        out.push_str(&format!("graph_digest: {}\n", graph_digest.to_hex()));
        out.push_str("---\n");
        out.push_str(&format!(
            "# Evidence Graph ({})\n\n",
            &canonical.mmr_root.to_hex()[..16]
        ));
        out.push_str("## Objects\n\n");

        for node in &canonical.nodes {
            let id_hex = node.record_hash.to_hex();
            let escaped_kind = escape_og_inline(&node.kind)?;
            out.push_str(&format!("### object:{id_hex}\n"));
            out.push_str(&format!("- id: `{id_hex}`\n"));
            out.push_str(&format!("- kind: `{escaped_kind}`\n"));
            out.push_str(&format!("- subject: `{}`\n", node.subject.to_hex()));
            out.push_str(&format!(
                "- payload_digest: `{}`\n",
                node.payload_digest.to_hex()
            ));
            match node.policy_digest {
                Some(policy) => out.push_str(&format!("- policy_digest: `{}`\n", policy.to_hex())),
                None => out.push_str("- policy_digest: `none`\n"),
            }
            out.push_str(&format!("- leaf_index: {}\n", node.leaf_index));
            if node.causal_parents.is_empty() {
                out.push_str("- parents: `none`\n\n");
            } else {
                let refs: Vec<String> = node
                    .causal_parents
                    .iter()
                    .map(|p| format!("[[object:{}]]", p.to_hex()))
                    .collect();
                out.push_str(&format!("- parents: {}\n\n", refs.join(", ")));
            }
        }

        out.push_str("## References\n\n");
        if canonical.edges.is_empty() {
            out.push_str("- none\n");
        } else {
            for edge in &canonical.edges {
                out.push_str(&format!(
                    "- [[object:{}]] --({})--> [[object:{}]]\n",
                    edge.from.to_hex(),
                    edge.relation,
                    edge.to.to_hex()
                ));
            }
        }

        let content_digest = compute_artifact_digest(GraphExportFormat::Og, &out);
        Ok(ExportArtifact {
            format: GraphExportFormat::Og,
            schema_version: EXPORT_SCHEMA_VERSION_OG.to_string(),
            content: out,
            content_digest,
            mmr_root: canonical.mmr_root,
            node_count: canonical.nodes.len(),
            edge_count: canonical.edges.len(),
        })
    }
}

impl EvidenceGraphValidator for OgFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::Og
    }

    fn validate(&self, payload: &str) -> Result<ValidationReport, GraphExportError> {
        check_payload_size(payload)?;
        if payload.contains('\r') || payload.contains('\0') {
            return Err(GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "quebras de linha CRLF ou byte NUL são proibidos em .og canônico"
                    .to_string(),
            });
        }

        let rest =
            payload
                .strip_prefix("---\n")
                .ok_or_else(|| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: "frontmatter YAML inicial (`---`) ausente".to_string(),
                })?;
        let (fm_block, body) =
            rest.split_once("\n---\n")
                .ok_or_else(|| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: "fechamento de frontmatter YAML (`---`) ausente".to_string(),
                })?;

        let mut fm: BTreeMap<&str, &str> = BTreeMap::new();
        for line in fm_block.lines() {
            let (k, v) =
                line.split_once(": ")
                    .ok_or_else(|| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Og,
                        detail: format!("linha de frontmatter inválida: `{line}`"),
                    })?;
            if !matches!(
                k,
                "schema"
                    | "mmr_root"
                    | "mmr_leaf_count"
                    | "node_count"
                    | "edge_count"
                    | "graph_digest"
            ) {
                return Err(GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: format!("campo desconhecido no frontmatter: `{k}`"),
                });
            }
            if fm.insert(k, v).is_some() {
                return Err(GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: format!("campo duplicado no frontmatter: `{k}`"),
                });
            }
        }

        let schema = *fm
            .get("schema")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `schema` ausente no frontmatter".to_string(),
            })?;
        if schema != EXPORT_SCHEMA_VERSION_OG {
            return Err(GraphExportError::SchemaVersionMismatch {
                format: GraphExportFormat::Og,
                expected: EXPORT_SCHEMA_VERSION_OG.to_string(),
                actual: schema.to_string(),
            });
        }
        let mmr_root = parse_nonzero_digest32(
            "mmr_root",
            fm.get("mmr_root")
                .ok_or_else(|| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: "campo `mmr_root` ausente".to_string(),
                })?,
        )?;
        let mmr_leaf_count: u64 = fm
            .get("mmr_leaf_count")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `mmr_leaf_count` ausente".to_string(),
            })?
            .parse()
            .map_err(|_| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "mmr_leaf_count inválido".to_string(),
            })?;
        let declared_node_count: usize = fm
            .get("node_count")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `node_count` ausente".to_string(),
            })?
            .parse()
            .map_err(|_| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "node_count inválido".to_string(),
            })?;
        let declared_edge_count: usize = fm
            .get("edge_count")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `edge_count` ausente".to_string(),
            })?
            .parse()
            .map_err(|_| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "edge_count inválido".to_string(),
            })?;
        let declared_graph_digest = parse_nonzero_digest32(
            "graph_digest",
            fm.get("graph_digest")
                .ok_or_else(|| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: "campo `graph_digest` ausente".to_string(),
                })?,
        )?;

        let (_, after_objects) =
            body.split_once("## Objects\n\n")
                .ok_or_else(|| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Og,
                    detail: "seção `## Objects` ausente".to_string(),
                })?;
        let (objects_section, refs_section) = after_objects
            .split_once("## References\n\n")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "seção `## References` ausente".to_string(),
            })?;

        let mut nodes = Vec::new();
        let mut current_lines: Vec<&str> = Vec::new();
        for line in objects_section.lines() {
            if line.starts_with("### object:") {
                if !current_lines.is_empty() {
                    nodes.push(parse_og_node_block(&current_lines)?);
                    current_lines.clear();
                }
                current_lines.push(line);
            } else if !line.trim().is_empty() {
                current_lines.push(line);
            }
        }
        if !current_lines.is_empty() {
            nodes.push(parse_og_node_block(&current_lines)?);
        }

        let mut edges = Vec::new();
        for line in refs_section.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed == "- none" {
                continue;
            }
            let item =
                trimmed
                    .strip_prefix("- ")
                    .ok_or_else(|| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Og,
                        detail: format!("referência malformada: `{trimmed}`"),
                    })?;
            let (left, right) =
                item.split_once(" --(")
                    .ok_or_else(|| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Og,
                        detail: format!("seta de referência ausente: `{trimmed}`"),
                    })?;
            let (relation, target) =
                right
                    .split_once(")--> ")
                    .ok_or_else(|| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Og,
                        detail: format!("destino de referência ausente: `{trimmed}`"),
                    })?;
            let from = parse_og_object_ref(left)?;
            let to = parse_og_object_ref(target)?;
            edges.push(EvidenceGraphEdge {
                from,
                to,
                relation: relation.to_string(),
            });
        }

        if nodes.len() != declared_node_count || edges.len() != declared_edge_count {
            return Err(GraphExportError::ReferentialIntegrityViolation {
                detail: format!(
                    "contagem no frontmatter (nodes={declared_node_count}, edges={declared_edge_count}) diverge do corpo (nodes={}, edges={})",
                    nodes.len(),
                    edges.len()
                ),
            });
        }

        let snapshot = EvidenceGraphSnapshot {
            mmr_root,
            mmr_leaf_count,
            nodes,
            edges,
        };
        snapshot.verify_integrity()?;

        let actual_graph_digest = snapshot.canonical_digest()?;
        if actual_graph_digest != declared_graph_digest {
            return Err(GraphExportError::IntegrityDigestMismatch {
                format: GraphExportFormat::Og,
                expected: actual_graph_digest,
                actual: declared_graph_digest,
            });
        }

        // Verifica determinismo canônico estrito: a re-exportação deve ser byte-a-byte idêntica.
        let reexported = self.export(&snapshot)?;
        if reexported.content != payload {
            return Err(GraphExportError::IntegrityDigestMismatch {
                format: GraphExportFormat::Og,
                expected: reexported.content_digest,
                actual: compute_artifact_digest(GraphExportFormat::Og, payload),
            });
        }

        Ok(ValidationReport {
            format: GraphExportFormat::Og,
            schema_version: EXPORT_SCHEMA_VERSION_OG.to_string(),
            content_digest: reexported.content_digest,
            mmr_root: snapshot.mmr_root,
            node_count: snapshot.nodes.len(),
            edge_count: snapshot.edges.len(),
            verified_referential_integrity: true,
        })
    }
}

fn parse_og_node_block(lines: &[&str]) -> Result<EvidenceGraphNode, GraphExportError> {
    if lines.len() != 8 {
        return Err(GraphExportError::MalformedFormat {
            format: GraphExportFormat::Og,
            detail: format!(
                "bloco de objeto .og deve conter 8 linhas, obtido {}",
                lines.len()
            ),
        });
    }
    let header_hash = parse_nonzero_digest32(
        "object_header",
        lines[0]
            .strip_prefix("### object:")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: format!("cabeçalho de objeto inválido: `{}`", lines[0]),
            })?,
    )?;
    let id_val = strip_og_backticks(
        lines[1]
            .strip_prefix("- id: ")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `- id:` ausente".to_string(),
            })?,
        "id",
    )?;
    let record_hash = parse_nonzero_digest32("id", id_val)?;
    if record_hash != header_hash {
        return Err(GraphExportError::ReferentialIntegrityViolation {
            detail: format!(
                "cabeçalho object:{} diverge de id {}",
                header_hash.to_hex(),
                record_hash.to_hex()
            ),
        });
    }

    let kind_raw = strip_og_backticks(
        lines[2]
            .strip_prefix("- kind: ")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `- kind:` ausente".to_string(),
            })?,
        "kind",
    )?;
    let kind = unescape_og_inline(kind_raw)?;

    let subject_raw = strip_og_backticks(
        lines[3]
            .strip_prefix("- subject: ")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `- subject:` ausente".to_string(),
            })?,
        "subject",
    )?;
    let subject = parse_digest32("subject", subject_raw)?;

    let payload_raw = strip_og_backticks(
        lines[4].strip_prefix("- payload_digest: ").ok_or_else(|| {
            GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `- payload_digest:` ausente".to_string(),
            }
        })?,
        "payload_digest",
    )?;
    let payload_digest = parse_nonzero_digest32("payload_digest", payload_raw)?;

    let policy_raw = strip_og_backticks(
        lines[5].strip_prefix("- policy_digest: ").ok_or_else(|| {
            GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `- policy_digest:` ausente".to_string(),
            }
        })?,
        "policy_digest",
    )?;
    let policy_digest = if policy_raw == "none" {
        None
    } else {
        Some(parse_digest32("policy_digest", policy_raw)?)
    };

    let leaf_index: u64 = lines[6]
        .strip_prefix("- leaf_index: ")
        .ok_or_else(|| GraphExportError::MalformedFormat {
            format: GraphExportFormat::Og,
            detail: "campo `- leaf_index:` ausente".to_string(),
        })?
        .parse()
        .map_err(|_| GraphExportError::MalformedFormat {
            format: GraphExportFormat::Og,
            detail: "leaf_index inválido".to_string(),
        })?;

    let parents_raw =
        lines[7]
            .strip_prefix("- parents: ")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Og,
                detail: "campo `- parents:` ausente".to_string(),
            })?;
    let causal_parents = if parents_raw == "`none`" {
        Vec::new()
    } else {
        let mut parents = Vec::new();
        for token in parents_raw.split(", ") {
            parents.push(parse_og_object_ref(token)?);
        }
        parents
    };

    Ok(EvidenceGraphNode {
        record_hash,
        kind,
        subject,
        payload_digest,
        policy_digest,
        causal_parents,
        leaf_index,
        onchain_tx_hash: None,
        onchain_block_number: None,
    })
}

// ---------------------------------------------------------------------------
// 2. Formato `.graphml` — GraphML XML determinístico e fail-closed contra XXE
// ---------------------------------------------------------------------------

const GRAPHML_XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
const GRAPHML_NAMESPACE: &str = "http://graphml.graphdrawing.org/xmlns";

fn escape_xml_text(value: &str) -> Result<String, GraphExportError> {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if ((c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r')) || c == '\x7f' => {
                return Err(GraphExportError::UnsafeXmlConstruct {
                    construct: format!("caractere de controle XML proibido U+{:04X}", c as u32),
                });
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

fn unescape_xml_text(value: &str) -> Result<String, GraphExportError> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let semi_idx = after_amp
            .find(';')
            .ok_or_else(|| GraphExportError::UnsafeXmlConstruct {
                construct: "referência de entidade XML sem terminador `;`".to_string(),
            })?;
        let entity = &after_amp[..semi_idx];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                return Err(GraphExportError::UnsafeXmlConstruct {
                    construct: format!("entidade XML não permitida `&{other};`"),
                });
            }
        }
        rest = &after_amp[semi_idx + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Bloqueia proativamente vetores XXE, DTD, entidades customizadas/paramétricas, CDATA,
/// instruções de processamento extras e esquemas externos antes de qualquer parsing XML.
fn enforce_xml_xxe_fail_closed(payload: &str) -> Result<(), GraphExportError> {
    check_payload_size(payload)?;
    if payload.contains('\0') {
        return Err(GraphExportError::UnsafeXmlConstruct {
            construct: "byte NUL proibido em XML".to_string(),
        });
    }
    for ch in payload.chars() {
        if ((ch as u32) < 0x20 && !matches!(ch, '\t' | '\n' | '\r')) || ch == '\x7f' {
            return Err(GraphExportError::UnsafeXmlConstruct {
                construct: format!("caractere de controle XML proibido U+{:04X}", ch as u32),
            });
        }
    }

    let upper = payload.to_ascii_uppercase();
    for forbidden in [
        "<!DOCTYPE",
        "<!ENTITY",
        "<!ELEMENT",
        "<!ATTLIST",
        "<!NOTATION",
        "<![CDATA[",
        "<!--",
        "XINCLUDE",
    ] {
        if upper.contains(forbidden) {
            return Err(GraphExportError::UnsafeXmlConstruct {
                construct: format!("declaração/seção proibida `{forbidden}`"),
            });
        }
    }

    // Rejeita palavras-chave de resolução externa dentro de tags `<...>`.
    let mut scan = payload;
    while let Some(open) = scan.find('<') {
        let after = &scan[open + 1..];
        let close = after
            .find('>')
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::GraphMl,
                detail: "tag XML não fechada".to_string(),
            })?;
        let tag_body = &after[..close];
        let tag_upper = tag_body.to_ascii_uppercase();
        if tag_upper.contains("SYSTEM") || tag_upper.contains("PUBLIC") {
            return Err(GraphExportError::UnsafeXmlConstruct {
                construct: "identificador externo SYSTEM/PUBLIC proibido".to_string(),
            });
        }
        scan = &after[close + 1..];
    }

    // Rejeita qualquer esquema externo exceto exatamente o namespace canônico do GraphML.
    let lower = payload.to_ascii_lowercase();
    for scheme in [
        "file://",
        "https://",
        "ftp://",
        "php://",
        "expect://",
        "gopher://",
        "jar://",
        "data:",
    ] {
        if lower.contains(scheme) {
            return Err(GraphExportError::UnsafeXmlConstruct {
                construct: format!("esquema externo proibido `{scheme}`"),
            });
        }
    }
    let mut http_scan = lower.as_str();
    while let Some(idx) = http_scan.find("http://") {
        let candidate = &http_scan[idx..];
        if !candidate.starts_with(GRAPHML_NAMESPACE) {
            return Err(GraphExportError::UnsafeXmlConstruct {
                construct: "URI HTTP externa não autorizada em GraphML".to_string(),
            });
        }
        http_scan = &candidate[GRAPHML_NAMESPACE.len()..];
    }

    // Exige exatamente uma declaração XML no início e proíbe outras processing instructions `<?`.
    let after_decl = payload.strip_prefix(GRAPHML_XML_DECL).ok_or_else(|| {
        GraphExportError::MalformedFormat {
            format: GraphExportFormat::GraphMl,
            detail: format!("declaração XML canônica ausente (`{GRAPHML_XML_DECL}`)"),
        }
    })?;
    if after_decl.contains("<?") {
        return Err(GraphExportError::UnsafeXmlConstruct {
            construct: "processing instruction XML adicional proibida".to_string(),
        });
    }

    // Verifica todas as referências `&...;` no documento inteiro (apenas as 5 predefinidas XML).
    let mut amp_scan = payload;
    while let Some(idx) = amp_scan.find('&') {
        let after = &amp_scan[idx + 1..];
        let semi = after
            .find(';')
            .ok_or_else(|| GraphExportError::UnsafeXmlConstruct {
                construct: "caractere `&` não escapado ou entidade incompleta".to_string(),
            })?;
        let name = &after[..semi];
        if !matches!(name, "amp" | "lt" | "gt" | "quot" | "apos") {
            return Err(GraphExportError::UnsafeXmlConstruct {
                construct: format!("entidade XML não permitida `&{name};`"),
            });
        }
        amp_scan = &after[semi + 1..];
    }

    Ok(())
}

impl EvidenceGraphExporter for GraphMlFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::GraphMl
    }

    fn export(&self, snapshot: &EvidenceGraphSnapshot) -> Result<ExportArtifact, GraphExportError> {
        let canonical = snapshot.canonicalized()?;

        let mut out = String::new();
        out.push_str(GRAPHML_XML_DECL);
        out.push('\n');
        out.push_str(&format!("<graphml xmlns=\"{GRAPHML_NAMESPACE}\">\n"));
        out.push_str(
            "  <key id=\"d_schema\" for=\"graph\" attr.name=\"schema\" attr.type=\"string\"/>\n",
        );
        out.push_str("  <key id=\"d_mmr_root\" for=\"graph\" attr.name=\"mmr_root\" attr.type=\"string\"/>\n");
        out.push_str("  <key id=\"d_mmr_leaf_count\" for=\"graph\" attr.name=\"mmr_leaf_count\" attr.type=\"long\"/>\n");
        out.push_str(
            "  <key id=\"d_kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n",
        );
        out.push_str(
            "  <key id=\"d_subject\" for=\"node\" attr.name=\"subject\" attr.type=\"string\"/>\n",
        );
        out.push_str("  <key id=\"d_payload\" for=\"node\" attr.name=\"payload_digest\" attr.type=\"string\"/>\n");
        out.push_str("  <key id=\"d_policy\" for=\"node\" attr.name=\"policy_digest\" attr.type=\"string\"/>\n");
        out.push_str("  <key id=\"d_leaf_index\" for=\"node\" attr.name=\"leaf_index\" attr.type=\"long\"/>\n");
        out.push_str("  <key id=\"d_causal_parents\" for=\"node\" attr.name=\"causal_parents\" attr.type=\"string\"/>\n");
        out.push_str(
            "  <key id=\"d_relation\" for=\"edge\" attr.name=\"relation\" attr.type=\"string\"/>\n",
        );
        out.push_str("  <graph id=\"arkhe_evidence_graph\" edgedefault=\"directed\">\n");
        out.push_str(&format!(
            "    <data key=\"d_schema\">{EXPORT_SCHEMA_VERSION_GRAPHML}</data>\n"
        ));
        out.push_str(&format!(
            "    <data key=\"d_mmr_root\">{}</data>\n",
            canonical.mmr_root.to_hex()
        ));
        out.push_str(&format!(
            "    <data key=\"d_mmr_leaf_count\">{}</data>\n",
            canonical.mmr_leaf_count
        ));

        for node in &canonical.nodes {
            let id_hex = node.record_hash.to_hex();
            let escaped_kind = escape_xml_text(&node.kind)?;
            let policy = node
                .policy_digest
                .map(|p| p.to_hex())
                .unwrap_or_else(|| "none".to_string());
            let parents: Vec<String> = node.causal_parents.iter().map(Digest32::to_hex).collect();
            out.push_str(&format!("    <node id=\"n_{id_hex}\">\n"));
            out.push_str(&format!(
                "      <data key=\"d_kind\">{escaped_kind}</data>\n"
            ));
            out.push_str(&format!(
                "      <data key=\"d_subject\">{}</data>\n",
                node.subject.to_hex()
            ));
            out.push_str(&format!(
                "      <data key=\"d_payload\">{}</data>\n",
                node.payload_digest.to_hex()
            ));
            out.push_str(&format!("      <data key=\"d_policy\">{policy}</data>\n"));
            out.push_str(&format!(
                "      <data key=\"d_leaf_index\">{}</data>\n",
                node.leaf_index
            ));
            out.push_str(&format!(
                "      <data key=\"d_causal_parents\">{}</data>\n",
                parents.join(",")
            ));
            out.push_str("    </node>\n");
        }

        for (idx, edge) in canonical.edges.iter().enumerate() {
            out.push_str(&format!(
                "    <edge id=\"e_{idx}\" source=\"n_{}\" target=\"n_{}\">\n",
                edge.from.to_hex(),
                edge.to.to_hex()
            ));
            out.push_str(&format!(
                "      <data key=\"d_relation\">{}</data>\n",
                escape_xml_text(&edge.relation)?
            ));
            out.push_str("    </edge>\n");
        }

        out.push_str("  </graph>\n");
        out.push_str("</graphml>\n");

        let content_digest = compute_artifact_digest(GraphExportFormat::GraphMl, &out);
        Ok(ExportArtifact {
            format: GraphExportFormat::GraphMl,
            schema_version: EXPORT_SCHEMA_VERSION_GRAPHML.to_string(),
            content: out,
            content_digest,
            mmr_root: canonical.mmr_root,
            node_count: canonical.nodes.len(),
            edge_count: canonical.edges.len(),
        })
    }
}

fn parse_xml_data_element(line: &str, expected_key: &str) -> Result<String, GraphExportError> {
    let prefix = format!("<data key=\"{expected_key}\">");
    let inner = line
        .trim()
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix("</data>"))
        .ok_or_else(|| GraphExportError::MalformedFormat {
            format: GraphExportFormat::GraphMl,
            detail: format!("elemento `<data key=\"{expected_key}\">` ausente ou malformado"),
        })?;
    if inner.contains('<') || inner.contains('>') {
        return Err(GraphExportError::UnsafeXmlConstruct {
            construct: "conteúdo XML aninhado inesperado em <data>".to_string(),
        });
    }
    unescape_xml_text(inner)
}

impl EvidenceGraphValidator for GraphMlFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::GraphMl
    }

    fn validate(&self, payload: &str) -> Result<ValidationReport, GraphExportError> {
        enforce_xml_xxe_fail_closed(payload)?;
        if payload.contains('\r') {
            return Err(GraphExportError::MalformedFormat {
                format: GraphExportFormat::GraphMl,
                detail: "quebras de linha CRLF são proibidas em .graphml canônico".to_string(),
            });
        }

        let lines: Vec<&str> = payload.lines().collect();
        if lines.len() < 17 {
            return Err(GraphExportError::MalformedFormat {
                format: GraphExportFormat::GraphMl,
                detail: "documento GraphML truncado".to_string(),
            });
        }
        if lines[0] != GRAPHML_XML_DECL
            || lines[1] != format!("<graphml xmlns=\"{GRAPHML_NAMESPACE}\">")
        {
            return Err(GraphExportError::MalformedFormat {
                format: GraphExportFormat::GraphMl,
                detail: "cabeçalho `<graphml>` inválido".to_string(),
            });
        }
        if lines[lines.len() - 2] != "  </graph>" || lines[lines.len() - 1] != "</graphml>" {
            return Err(GraphExportError::MalformedFormat {
                format: GraphExportFormat::GraphMl,
                detail: "fechamento `</graph></graphml>` inválido".to_string(),
            });
        }

        let graph_start = lines
            .iter()
            .position(|l| *l == "  <graph id=\"arkhe_evidence_graph\" edgedefault=\"directed\">")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::GraphMl,
                detail: "elemento `<graph id=\"arkhe_evidence_graph\" edgedefault=\"directed\">` ausente"
                    .to_string(),
            })?;

        let schema = parse_xml_data_element(lines[graph_start + 1], "d_schema")?;
        if schema != EXPORT_SCHEMA_VERSION_GRAPHML {
            return Err(GraphExportError::SchemaVersionMismatch {
                format: GraphExportFormat::GraphMl,
                expected: EXPORT_SCHEMA_VERSION_GRAPHML.to_string(),
                actual: schema,
            });
        }
        let mmr_root = parse_nonzero_digest32(
            "d_mmr_root",
            &parse_xml_data_element(lines[graph_start + 2], "d_mmr_root")?,
        )?;
        let mmr_leaf_count: u64 =
            parse_xml_data_element(lines[graph_start + 3], "d_mmr_leaf_count")?
                .parse()
                .map_err(|_| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::GraphMl,
                    detail: "d_mmr_leaf_count inválido".to_string(),
                })?;

        let mut idx = graph_start + 4;
        let end = lines.len() - 2;
        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        while idx < end {
            let line = lines[idx].trim();
            if let Some(rest) = line.strip_prefix("<node id=\"n_") {
                let id_hex =
                    rest.strip_suffix("\">")
                        .ok_or_else(|| GraphExportError::MalformedFormat {
                            format: GraphExportFormat::GraphMl,
                            detail: format!("tag `<node>` malformada: `{line}`"),
                        })?;
                if idx + 7 >= end {
                    return Err(GraphExportError::MalformedFormat {
                        format: GraphExportFormat::GraphMl,
                        detail: "bloco `<node>` truncado".to_string(),
                    });
                }
                let record_hash = parse_nonzero_digest32("node.id", id_hex)?;
                let kind = parse_xml_data_element(lines[idx + 1], "d_kind")?;
                let subject = parse_digest32(
                    "d_subject",
                    &parse_xml_data_element(lines[idx + 2], "d_subject")?,
                )?;
                let payload_digest = parse_nonzero_digest32(
                    "d_payload",
                    &parse_xml_data_element(lines[idx + 3], "d_payload")?,
                )?;
                let policy_str = parse_xml_data_element(lines[idx + 4], "d_policy")?;
                let policy_digest = if policy_str == "none" {
                    None
                } else {
                    Some(parse_digest32("d_policy", &policy_str)?)
                };
                let leaf_index: u64 = parse_xml_data_element(lines[idx + 5], "d_leaf_index")?
                    .parse()
                    .map_err(|_| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::GraphMl,
                        detail: "d_leaf_index inválido".to_string(),
                    })?;
                let parents_str = parse_xml_data_element(lines[idx + 6], "d_causal_parents")?;
                let causal_parents = if parents_str.is_empty() {
                    Vec::new()
                } else {
                    let mut parents = Vec::new();
                    for p in parents_str.split(',') {
                        parents.push(parse_nonzero_digest32("d_causal_parents", p)?);
                    }
                    parents
                };
                if lines[idx + 7].trim() != "</node>" {
                    return Err(GraphExportError::MalformedFormat {
                        format: GraphExportFormat::GraphMl,
                        detail: "tag `</node>` ausente".to_string(),
                    });
                }
                nodes.push(EvidenceGraphNode {
                    record_hash,
                    kind,
                    subject,
                    payload_digest,
                    policy_digest,
                    causal_parents,
                    leaf_index,
                    onchain_tx_hash: None,
                    onchain_block_number: None,
                });
                idx += 8;
            } else if let Some(rest) = line.strip_prefix("<edge id=\"e_") {
                if idx + 2 >= end {
                    return Err(GraphExportError::MalformedFormat {
                        format: GraphExportFormat::GraphMl,
                        detail: "bloco `<edge>` truncado".to_string(),
                    });
                }
                let (_, after_id) = rest.split_once("\" source=\"n_").ok_or_else(|| {
                    GraphExportError::MalformedFormat {
                        format: GraphExportFormat::GraphMl,
                        detail: format!("atributo `source` inválido em `<edge>`: `{line}`"),
                    }
                })?;
                let (from_hex, after_from) =
                    after_id.split_once("\" target=\"n_").ok_or_else(|| {
                        GraphExportError::MalformedFormat {
                            format: GraphExportFormat::GraphMl,
                            detail: format!("atributo `target` inválido em `<edge>`: `{line}`"),
                        }
                    })?;
                let to_hex = after_from.strip_suffix("\">").ok_or_else(|| {
                    GraphExportError::MalformedFormat {
                        format: GraphExportFormat::GraphMl,
                        detail: format!("fechamento de `<edge>` inválido: `{line}`"),
                    }
                })?;
                let from = parse_nonzero_digest32("edge.source", from_hex)?;
                let to = parse_nonzero_digest32("edge.target", to_hex)?;
                let relation = parse_xml_data_element(lines[idx + 1], "d_relation")?;
                if lines[idx + 2].trim() != "</edge>" {
                    return Err(GraphExportError::MalformedFormat {
                        format: GraphExportFormat::GraphMl,
                        detail: "tag `</edge>` ausente".to_string(),
                    });
                }
                edges.push(EvidenceGraphEdge { from, to, relation });
                idx += 3;
            } else {
                return Err(GraphExportError::MalformedFormat {
                    format: GraphExportFormat::GraphMl,
                    detail: format!("elemento GraphML inesperado: `{line}`"),
                });
            }
        }

        let snapshot = EvidenceGraphSnapshot {
            mmr_root,
            mmr_leaf_count,
            nodes,
            edges,
        };
        snapshot.verify_integrity()?;

        let reexported = self.export(&snapshot)?;
        if reexported.content != payload {
            return Err(GraphExportError::IntegrityDigestMismatch {
                format: GraphExportFormat::GraphMl,
                expected: reexported.content_digest,
                actual: compute_artifact_digest(GraphExportFormat::GraphMl, payload),
            });
        }

        Ok(ValidationReport {
            format: GraphExportFormat::GraphMl,
            schema_version: EXPORT_SCHEMA_VERSION_GRAPHML.to_string(),
            content_digest: reexported.content_digest,
            mmr_root: snapshot.mmr_root,
            node_count: snapshot.nodes.len(),
            edge_count: snapshot.edges.len(),
            verified_referential_integrity: true,
        })
    }
}

// ---------------------------------------------------------------------------
// 3. Formato `.dot` — Graphviz DOT determinístico com escape seguro
// ---------------------------------------------------------------------------

fn escape_dot_quoted(value: &str) -> Result<String, GraphExportError> {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                return Err(GraphExportError::UnsafeDotInput {
                    detail: format!("caractere de controle proibido U+{:04X}", c as u32),
                });
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

fn parse_dot_quoted_string(input: &str) -> Result<(String, &str), GraphExportError> {
    let mut chars = input.char_indices();
    match chars.next() {
        Some((_, '"')) => {}
        _ => {
            return Err(GraphExportError::UnsafeDotInput {
                detail: "valor de atributo DOT deve ser delimitado por aspas duplas".to_string(),
            });
        }
    }
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, &input[idx + 1..])),
            '\\' => match chars.next() {
                Some((_, '\\')) => out.push('\\'),
                Some((_, '"')) => out.push('"'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                _ => {
                    return Err(GraphExportError::UnsafeDotInput {
                        detail: "sequência de escape DOT inválida".to_string(),
                    });
                }
            },
            c if (c as u32) < 0x20 || c == '\x7f' => {
                return Err(GraphExportError::UnsafeDotInput {
                    detail: "caractere de controle proibido em string DOT".to_string(),
                });
            }
            c => out.push(c),
        }
    }
    Err(GraphExportError::UnsafeDotInput {
        detail: "string DOT sem aspas de fechamento".to_string(),
    })
}

fn parse_dot_attr_list(raw: &str) -> Result<BTreeMap<String, String>, GraphExportError> {
    let inner = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix("];"))
        .ok_or_else(|| GraphExportError::UnsafeDotInput {
            detail: format!("lista de atributos DOT malformada: `{raw}`"),
        })?;
    let mut attrs = BTreeMap::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let eq = rest
            .find('=')
            .ok_or_else(|| GraphExportError::UnsafeDotInput {
                detail: format!("atributo DOT sem `=`: `{rest}`"),
            })?;
        let key = rest[..eq].trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(GraphExportError::UnsafeDotInput {
                detail: format!("nome de atributo DOT inválido: `{key}`"),
            });
        }
        let after_eq = rest[eq + 1..].trim_start();
        if after_eq.starts_with('<') {
            return Err(GraphExportError::UnsafeDotInput {
                detail: "rótulo HTML-like `<...>` não é permitido em DOT fail-closed".to_string(),
            });
        }
        let (val, after_val) = parse_dot_quoted_string(after_eq)?;
        if attrs.insert(key.to_string(), val).is_some() {
            return Err(GraphExportError::UnsafeDotInput {
                detail: format!("atributo DOT duplicado: `{key}`"),
            });
        }
        rest = after_val.trim_start();
        if let Some(next) = rest.strip_prefix(',') {
            rest = next.trim_start();
            if rest.is_empty() {
                return Err(GraphExportError::UnsafeDotInput {
                    detail: "vírgula pendente em atributos DOT".to_string(),
                });
            }
        } else if !rest.is_empty() {
            return Err(GraphExportError::UnsafeDotInput {
                detail: format!("token inesperado após atributo DOT: `{rest}`"),
            });
        }
    }
    Ok(attrs)
}

impl EvidenceGraphExporter for DotFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::Dot
    }

    fn export(&self, snapshot: &EvidenceGraphSnapshot) -> Result<ExportArtifact, GraphExportError> {
        let canonical = snapshot.canonicalized()?;

        let mut out = String::new();
        out.push_str("digraph \"arkhe_evidence_graph\" {\n");
        out.push_str(&format!(
            "  graph [arkhe_schema=\"{EXPORT_SCHEMA_VERSION_DOT}\", mmr_root=\"{}\", mmr_leaf_count=\"{}\"];\n",
            canonical.mmr_root.to_hex(),
            canonical.mmr_leaf_count
        ));

        for node in &canonical.nodes {
            let id_hex = node.record_hash.to_hex();
            let escaped_kind = escape_dot_quoted(&node.kind)?;
            let label = format!("{escaped_kind}\\n{}", &id_hex[..12]);
            let policy = node
                .policy_digest
                .map(|p| p.to_hex())
                .unwrap_or_else(|| "none".to_string());
            let parents: Vec<String> = node.causal_parents.iter().map(Digest32::to_hex).collect();
            out.push_str(&format!(
                "  \"n_{id_hex}\" [label=\"{label}\", kind=\"{escaped_kind}\", subject=\"{}\", payload_digest=\"{}\", policy_digest=\"{policy}\", leaf_index=\"{}\", causal_parents=\"{}\"];\n",
                node.subject.to_hex(),
                node.payload_digest.to_hex(),
                node.leaf_index,
                parents.join(",")
            ));
        }

        for edge in &canonical.edges {
            out.push_str(&format!(
                "  \"n_{}\" -> \"n_{}\" [relation=\"{}\"];\n",
                edge.from.to_hex(),
                edge.to.to_hex(),
                escape_dot_quoted(&edge.relation)?
            ));
        }

        out.push_str("}\n");

        let content_digest = compute_artifact_digest(GraphExportFormat::Dot, &out);
        Ok(ExportArtifact {
            format: GraphExportFormat::Dot,
            schema_version: EXPORT_SCHEMA_VERSION_DOT.to_string(),
            content: out,
            content_digest,
            mmr_root: canonical.mmr_root,
            node_count: canonical.nodes.len(),
            edge_count: canonical.edges.len(),
        })
    }
}

impl EvidenceGraphValidator for DotFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::Dot
    }

    fn validate(&self, payload: &str) -> Result<ValidationReport, GraphExportError> {
        check_payload_size(payload)?;
        if payload.contains('\r') || payload.contains('\0') {
            return Err(GraphExportError::UnsafeDotInput {
                detail: "quebras de linha CRLF ou byte NUL são proibidos em .dot canônico"
                    .to_string(),
            });
        }
        for ch in payload.chars() {
            if (ch as u32) < 0x20 && ch != '\n' && ch != '\t' || ch == '\x7f' {
                return Err(GraphExportError::UnsafeDotInput {
                    detail: format!("caractere de controle proibido U+{:04X}", ch as u32),
                });
            }
        }

        let lines: Vec<&str> = payload.lines().collect();
        if lines.len() < 3
            || lines[0] != "digraph \"arkhe_evidence_graph\" {"
            || *lines.last().unwrap_or(&"") != "}"
        {
            return Err(GraphExportError::MalformedFormat {
                format: GraphExportFormat::Dot,
                detail: "envelope `digraph \"arkhe_evidence_graph\" { ... }` inválido".to_string(),
            });
        }

        let graph_stmt = lines[1].trim().strip_prefix("graph ").ok_or_else(|| {
            GraphExportError::MalformedFormat {
                format: GraphExportFormat::Dot,
                detail: "declaração `graph [...]` ausente".to_string(),
            }
        })?;
        let graph_attrs = parse_dot_attr_list(graph_stmt)?;
        let schema =
            graph_attrs
                .get("arkhe_schema")
                .ok_or_else(|| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Dot,
                    detail: "atributo `arkhe_schema` ausente".to_string(),
                })?;
        if schema != EXPORT_SCHEMA_VERSION_DOT {
            return Err(GraphExportError::SchemaVersionMismatch {
                format: GraphExportFormat::Dot,
                expected: EXPORT_SCHEMA_VERSION_DOT.to_string(),
                actual: schema.clone(),
            });
        }
        let mmr_root = parse_nonzero_digest32(
            "mmr_root",
            graph_attrs
                .get("mmr_root")
                .ok_or_else(|| GraphExportError::MalformedFormat {
                    format: GraphExportFormat::Dot,
                    detail: "atributo `mmr_root` ausente".to_string(),
                })?,
        )?;
        let mmr_leaf_count: u64 = graph_attrs
            .get("mmr_leaf_count")
            .ok_or_else(|| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Dot,
                detail: "atributo `mmr_leaf_count` ausente".to_string(),
            })?
            .parse()
            .map_err(|_| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Dot,
                detail: "mmr_leaf_count inválido".to_string(),
            })?;

        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        for &raw_line in &lines[2..lines.len() - 1] {
            let line = raw_line.trim();
            let (first_id, after_first) = parse_dot_quoted_string(line)?;
            let first_hex =
                first_id
                    .strip_prefix("n_")
                    .ok_or_else(|| GraphExportError::UnsafeDotInput {
                        detail: format!("identificador de nó DOT inválido: `{first_id}`"),
                    })?;
            let first_digest = parse_nonzero_digest32("dot.node_id", first_hex)?;
            let rest = after_first.trim_start();

            if let Some(after_arrow) = rest.strip_prefix("->") {
                let (second_id, after_second) = parse_dot_quoted_string(after_arrow.trim_start())?;
                let second_hex = second_id.strip_prefix("n_").ok_or_else(|| {
                    GraphExportError::UnsafeDotInput {
                        detail: format!("identificador de destino DOT inválido: `{second_id}`"),
                    }
                })?;
                let second_digest = parse_nonzero_digest32("dot.edge_target", second_hex)?;
                let attrs = parse_dot_attr_list(after_second)?;
                let relation = attrs
                    .get("relation")
                    .ok_or_else(|| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Dot,
                        detail: "atributo `relation` ausente em aresta DOT".to_string(),
                    })?
                    .clone();
                edges.push(EvidenceGraphEdge {
                    from: first_digest,
                    to: second_digest,
                    relation,
                });
            } else if rest.starts_with('[') {
                let attrs = parse_dot_attr_list(rest)?;
                let kind = attrs
                    .get("kind")
                    .ok_or_else(|| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Dot,
                        detail: "atributo `kind` ausente em nó DOT".to_string(),
                    })?
                    .clone();
                let subject = parse_digest32(
                    "subject",
                    attrs
                        .get("subject")
                        .ok_or_else(|| GraphExportError::MalformedFormat {
                            format: GraphExportFormat::Dot,
                            detail: "atributo `subject` ausente".to_string(),
                        })?,
                )?;
                let payload_digest = parse_nonzero_digest32(
                    "payload_digest",
                    attrs.get("payload_digest").ok_or_else(|| {
                        GraphExportError::MalformedFormat {
                            format: GraphExportFormat::Dot,
                            detail: "atributo `payload_digest` ausente".to_string(),
                        }
                    })?,
                )?;
                let policy_str = attrs.get("policy_digest").ok_or_else(|| {
                    GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Dot,
                        detail: "atributo `policy_digest` ausente".to_string(),
                    }
                })?;
                let policy_digest = if policy_str == "none" {
                    None
                } else {
                    Some(parse_digest32("policy_digest", policy_str)?)
                };
                let leaf_index: u64 = attrs
                    .get("leaf_index")
                    .ok_or_else(|| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Dot,
                        detail: "atributo `leaf_index` ausente".to_string(),
                    })?
                    .parse()
                    .map_err(|_| GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Dot,
                        detail: "leaf_index inválido".to_string(),
                    })?;
                let parents_str = attrs.get("causal_parents").ok_or_else(|| {
                    GraphExportError::MalformedFormat {
                        format: GraphExportFormat::Dot,
                        detail: "atributo `causal_parents` ausente".to_string(),
                    }
                })?;
                let causal_parents = if parents_str.is_empty() {
                    Vec::new()
                } else {
                    let mut parents = Vec::new();
                    for p in parents_str.split(',') {
                        parents.push(parse_nonzero_digest32("causal_parents", p)?);
                    }
                    parents
                };
                nodes.push(EvidenceGraphNode {
                    record_hash: first_digest,
                    kind,
                    subject,
                    payload_digest,
                    policy_digest,
                    causal_parents,
                    leaf_index,
                    onchain_tx_hash: None,
                    onchain_block_number: None,
                });
            } else {
                return Err(GraphExportError::UnsafeDotInput {
                    detail: format!("declaração DOT não autorizada: `{line}`"),
                });
            }
        }

        let snapshot = EvidenceGraphSnapshot {
            mmr_root,
            mmr_leaf_count,
            nodes,
            edges,
        };
        snapshot.verify_integrity()?;

        let reexported = self.export(&snapshot)?;
        if reexported.content != payload {
            return Err(GraphExportError::IntegrityDigestMismatch {
                format: GraphExportFormat::Dot,
                expected: reexported.content_digest,
                actual: compute_artifact_digest(GraphExportFormat::Dot, payload),
            });
        }

        Ok(ValidationReport {
            format: GraphExportFormat::Dot,
            schema_version: EXPORT_SCHEMA_VERSION_DOT.to_string(),
            content_digest: reexported.content_digest,
            mmr_root: snapshot.mmr_root,
            node_count: snapshot.nodes.len(),
            edge_count: snapshot.edges.len(),
            verified_referential_integrity: true,
        })
    }
}

// ---------------------------------------------------------------------------
// 4. Formato `.gai` — Graph AI integrado ao Evidence Graph F0.4 com round-trip
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct GaiIntegrityPayload<'a> {
    schema: &'a str,
    graph_id: &'a str,
    mmr_root: &'a str,
    mmr_leaf_count: u64,
    nodes: &'a [GaiNode],
    edges: &'a [GaiEdge],
    evidences: &'a [GaiEvidenceRef],
}

fn compute_gai_integrity_digest(doc: &GaiDocument) -> Result<Digest32, GraphExportError> {
    let payload = GaiIntegrityPayload {
        schema: &doc.schema,
        graph_id: &doc.graph_id,
        mmr_root: &doc.mmr_root,
        mmr_leaf_count: doc.mmr_leaf_count,
        nodes: &doc.nodes,
        edges: &doc.edges,
        evidences: &doc.evidences,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|e| GraphExportError::MalformedFormat {
        format: GraphExportFormat::Gai,
        detail: format!("falha ao serializar carga canônica .gai: {e}"),
    })?;
    Ok(Digest32::blake3(EXPORT_GAI_INTEGRITY_DOMAIN, &bytes))
}

impl EvidenceGraphExporter for GaiFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::Gai
    }

    fn export(&self, snapshot: &EvidenceGraphSnapshot) -> Result<ExportArtifact, GraphExportError> {
        let canonical = snapshot.canonicalized()?;
        let graph_id = canonical.canonical_digest()?.to_hex();

        let mut nodes = Vec::with_capacity(canonical.nodes.len());
        let mut evidences = Vec::with_capacity(canonical.nodes.len());
        for node in &canonical.nodes {
            let id_hex = node.record_hash.to_hex();
            let evidence_id = format!("ev:{id_hex}");
            nodes.push(GaiNode {
                id: id_hex.clone(),
                kind: node.kind.clone(),
                evidence_id: evidence_id.clone(),
                leaf_index: node.leaf_index,
            });
            evidences.push(GaiEvidenceRef {
                evidence_id,
                record_hash: id_hex,
                kind: node.kind.clone(),
                subject: node.subject.to_hex(),
                payload_digest: node.payload_digest.to_hex(),
                policy_digest: node.policy_digest.map(|p| p.to_hex()),
                causal_parents: node.causal_parents.iter().map(Digest32::to_hex).collect(),
                onchain_tx_hash: node.onchain_tx_hash.clone(),
                onchain_block_number: node.onchain_block_number,
            });
        }

        let edges: Vec<GaiEdge> = canonical
            .edges
            .iter()
            .map(|e| GaiEdge {
                from: e.from.to_hex(),
                to: e.to.to_hex(),
                relation: e.relation.clone(),
            })
            .collect();

        let mut doc = GaiDocument {
            schema: EXPORT_SCHEMA_VERSION_GAI.to_string(),
            graph_id,
            mmr_root: canonical.mmr_root.to_hex(),
            mmr_leaf_count: canonical.mmr_leaf_count,
            nodes,
            edges,
            evidences,
            integrity_digest: String::new(),
        };
        doc.integrity_digest = compute_gai_integrity_digest(&doc)?.to_hex();

        let mut out =
            serde_json::to_string_pretty(&doc).map_err(|e| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Gai,
                detail: format!("falha ao serializar JSON .gai: {e}"),
            })?;
        out.push('\n');

        let content_digest = compute_artifact_digest(GraphExportFormat::Gai, &out);
        Ok(ExportArtifact {
            format: GraphExportFormat::Gai,
            schema_version: EXPORT_SCHEMA_VERSION_GAI.to_string(),
            content: out,
            content_digest,
            mmr_root: canonical.mmr_root,
            node_count: canonical.nodes.len(),
            edge_count: canonical.edges.len(),
        })
    }
}

impl EvidenceGraphRoundTrip for GaiFormat {
    fn decode_snapshot(&self, payload: &str) -> Result<EvidenceGraphSnapshot, GraphExportError> {
        check_payload_size(payload)?;
        let doc: GaiDocument =
            serde_json::from_str(payload).map_err(|e| GraphExportError::MalformedFormat {
                format: GraphExportFormat::Gai,
                detail: format!("JSON .gai inválido ou com campos não permitidos: {e}"),
            })?;

        if doc.schema != EXPORT_SCHEMA_VERSION_GAI {
            return Err(GraphExportError::SchemaVersionMismatch {
                format: GraphExportFormat::Gai,
                expected: EXPORT_SCHEMA_VERSION_GAI.to_string(),
                actual: doc.schema,
            });
        }

        let declared_integrity = parse_nonzero_digest32("integrity_digest", &doc.integrity_digest)?;
        let expected_integrity = compute_gai_integrity_digest(&doc)?;
        if declared_integrity != expected_integrity {
            return Err(GraphExportError::IntegrityDigestMismatch {
                format: GraphExportFormat::Gai,
                expected: expected_integrity,
                actual: declared_integrity,
            });
        }

        let mmr_root = parse_nonzero_digest32("mmr_root", &doc.mmr_root)?;
        let declared_graph_id = parse_nonzero_digest32("graph_id", &doc.graph_id)?;

        // Indexa evidências e valida ausência de duplicatas / órfãos.
        let mut evidence_by_id: HashMap<&str, &GaiEvidenceRef> =
            HashMap::with_capacity(doc.evidences.len());
        for ev in &doc.evidences {
            if evidence_by_id.insert(ev.evidence_id.as_str(), ev).is_some() {
                return Err(GraphExportError::ReferentialIntegrityViolation {
                    detail: format!("evidence_id duplicado em .gai: `{}`", ev.evidence_id),
                });
            }
        }

        let mut referenced_evidences: HashSet<&str> = HashSet::with_capacity(doc.nodes.len());
        let mut nodes = Vec::with_capacity(doc.nodes.len());
        for node in &doc.nodes {
            let expected_ev_id = format!("ev:{}", node.id);
            if node.evidence_id != expected_ev_id {
                return Err(GraphExportError::ReferentialIntegrityViolation {
                    detail: format!(
                        "nó `{}` possui evidence_id inconsistente `{}`",
                        node.id, node.evidence_id
                    ),
                });
            }
            let ev = evidence_by_id
                .get(node.evidence_id.as_str())
                .copied()
                .ok_or_else(|| GraphExportError::ReferentialIntegrityViolation {
                    detail: format!(
                        "nó `{}` referencia evidência inexistente `{}`",
                        node.id, node.evidence_id
                    ),
                })?;
            referenced_evidences.insert(ev.evidence_id.as_str());

            if ev.record_hash != node.id || ev.kind != node.kind {
                return Err(GraphExportError::ReferentialIntegrityViolation {
                    detail: format!(
                        "divergência entre nó `{}` e evidência `{}`",
                        node.id, ev.evidence_id
                    ),
                });
            }

            let record_hash = parse_nonzero_digest32("record_hash", &ev.record_hash)?;
            let subject = parse_digest32("subject", &ev.subject)?;
            let payload_digest = parse_nonzero_digest32("payload_digest", &ev.payload_digest)?;
            let policy_digest = match &ev.policy_digest {
                Some(p) => Some(parse_digest32("policy_digest", p)?),
                None => None,
            };
            let mut causal_parents = Vec::with_capacity(ev.causal_parents.len());
            for p in &ev.causal_parents {
                causal_parents.push(parse_nonzero_digest32("causal_parents", p)?);
            }

            nodes.push(EvidenceGraphNode {
                record_hash,
                kind: ev.kind.clone(),
                subject,
                payload_digest,
                policy_digest,
                causal_parents,
                leaf_index: node.leaf_index,
                onchain_tx_hash: ev.onchain_tx_hash.clone(),
                onchain_block_number: ev.onchain_block_number,
            });
        }

        if referenced_evidences.len() != doc.evidences.len() {
            return Err(GraphExportError::ReferentialIntegrityViolation {
                detail: "documento .gai contém evidências órfãs não vinculadas a nenhum nó"
                    .to_string(),
            });
        }

        let mut edges = Vec::with_capacity(doc.edges.len());
        for edge in &doc.edges {
            edges.push(EvidenceGraphEdge {
                from: parse_nonzero_digest32("edge.from", &edge.from)?,
                to: parse_nonzero_digest32("edge.to", &edge.to)?,
                relation: edge.relation.clone(),
            });
        }

        let snapshot = EvidenceGraphSnapshot {
            mmr_root,
            mmr_leaf_count: doc.mmr_leaf_count,
            nodes,
            edges,
        };
        snapshot.verify_integrity()?;

        let expected_graph_id = snapshot.canonical_digest()?;
        if expected_graph_id != declared_graph_id {
            return Err(GraphExportError::IntegrityDigestMismatch {
                format: GraphExportFormat::Gai,
                expected: expected_graph_id,
                actual: declared_graph_id,
            });
        }

        snapshot.canonicalized()
    }
}

impl EvidenceGraphValidator for GaiFormat {
    fn format(&self) -> GraphExportFormat {
        GraphExportFormat::Gai
    }

    fn validate(&self, payload: &str) -> Result<ValidationReport, GraphExportError> {
        let snapshot = self.decode_snapshot(payload)?;
        let reexported = self.export(&snapshot)?;
        if reexported.content != payload {
            return Err(GraphExportError::IntegrityDigestMismatch {
                format: GraphExportFormat::Gai,
                expected: reexported.content_digest,
                actual: compute_artifact_digest(GraphExportFormat::Gai, payload),
            });
        }
        Ok(ValidationReport {
            format: GraphExportFormat::Gai,
            schema_version: EXPORT_SCHEMA_VERSION_GAI.to_string(),
            content_digest: reexported.content_digest,
            mmr_root: snapshot.mmr_root,
            node_count: snapshot.nodes.len(),
            edge_count: snapshot.edges.len(),
            verified_referential_integrity: true,
        })
    }
}

impl GaiFormat {
    /// Reconstrói um `WormGraph` verificado a partir de um artefato `.gai` (round-trip completo),
    /// reproduzindo a ordem exata das folhas (`leaf_index`) e validando `mmr_root` e `mmr_leaf_count`.
    pub async fn import_into_wormgraph(
        &self,
        payload: &str,
    ) -> Result<WormGraph, GraphExportError> {
        let snapshot = self.decode_snapshot(payload)?;
        let mut ordered_nodes = snapshot.nodes.clone();
        ordered_nodes.sort_by_key(|n| n.leaf_index);

        let graph = WormGraph::new();
        for node in &ordered_nodes {
            graph
                .append_verified(node.to_envelope())
                .await
                .map_err(|detail| GraphExportError::ReferentialIntegrityViolation { detail })?;
        }

        let actual_root = graph.mmr_root().await;
        let actual_len = graph.mmr_len().await as u64;
        if actual_root != snapshot.mmr_root || actual_len != snapshot.mmr_leaf_count {
            return Err(GraphExportError::MmrMetadataMismatch {
                detail: format!(
                    "round-trip .gai produziu MMR divergente: esperado (root={}, leaves={}), obtido (root={}, leaves={})",
                    snapshot.mmr_root.to_hex(),
                    snapshot.mmr_leaf_count,
                    actual_root.to_hex(),
                    actual_len
                ),
            });
        }

        Ok(graph)
    }
}
