//! Adaptador local ONNX/NLI para verificação de implicação semântica de citações
//! (AKG-CITE-0001 / AKG-CITE-0002).
//!
//! Contém a tabela de antônimos, extração de features do cross-encoder, parser e
//! encoder determinístico de `ModelProto` ONNX, utilitário `sha256_hex` e o
//! verificador fail-closed [`NliEntailmentVerifier`].

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::{
    build_evidence_cache, has_clause_antonym_or_role_inversion_from_analyzed,
    has_negation_mismatch_from_analyzed, validate_unicode_inputs, AnalyzedText, CitationError,
    CitationVerifier, Claim, Evidence, NliLabel, NliModelError, NliScore, OverlapVerifier,
};

// ---- Pinned local ONNX NLI cross-encoder ----

const ANTONYM_PAIRS: &[(&str, &str)] = &[
    ("prohibited", "permitted"),
    ("prohibited", "allowed"),
    ("prohibited", "authorized"),
    ("prohibit", "permit"),
    ("prohibit", "allow"),
    ("prohibits", "permits"),
    ("prohibits", "allows"),
    ("forbidden", "permitted"),
    ("forbidden", "allowed"),
    ("forbid", "permit"),
    ("forbids", "permits"),
    ("banned", "permitted"),
    ("banned", "allowed"),
    ("denied", "granted"),
    ("denied", "approved"),
    ("denied", "allowed"),
    ("deny", "grant"),
    ("denies", "grants"),
    ("disabled", "enabled"),
    ("disable", "enable"),
    ("unsafe", "safe"),
    ("invalid", "valid"),
    ("illegal", "legal"),
    ("unauthorized", "authorized"),
    ("rejected", "accepted"),
    ("rejected", "approved"),
    ("reject", "accept"),
    ("failed", "passed"),
    ("fail", "pass"),
    ("false", "true"),
    ("blocked", "allowed"),
    ("blocked", "unblocked"),
    ("blocked", "permitted"),
    ("mandatory", "optional"),
    ("required", "optional"),
    ("required", "prohibited"),
    ("excluded", "included"),
    ("exclude", "include"),
    ("increase", "decrease"),
    ("increased", "decreased"),
    ("higher", "lower"),
    ("more", "less"),
    ("always", "never"),
    ("all", "none"),
    // Portuguese policy antonym pairs (ASCII-folded).
    ("proibido", "permitido"),
    ("proibida", "permitida"),
    ("proibido", "autorizado"),
    ("proibida", "autorizada"),
    ("vedado", "permitido"),
    ("vedada", "permitida"),
    ("vedado", "autorizado"),
    ("vedada", "autorizada"),
    ("negado", "aprovado"),
    ("negada", "aprovada"),
    ("negado", "concedido"),
    ("negada", "concedida"),
    ("negado", "permitido"),
    ("negada", "permitida"),
    ("bloqueado", "liberado"),
    ("bloqueada", "liberada"),
    ("bloqueado", "desbloqueado"),
    ("bloqueada", "desbloqueada"),
    ("bloqueado", "permitido"),
    ("bloqueada", "permitida"),
    ("obrigatorio", "opcional"),
    ("obrigatoria", "opcional"),
    ("obrigatorio", "proibido"),
    ("obrigatoria", "proibida"),
    ("rejeitado", "aprovado"),
    ("rejeitada", "aprovada"),
    ("rejeitado", "aceito"),
    ("rejeitada", "aceita"),
    ("invalido", "valido"),
    ("invalida", "valida"),
    ("ilegal", "legal"),
    ("desabilitado", "habilitado"),
    ("desabilitada", "habilitada"),
    ("desativado", "ativado"),
    ("desativada", "ativada"),
    ("inseguro", "seguro"),
    ("insegura", "segura"),
    ("falso", "verdadeiro"),
    ("falsa", "verdadeira"),
    ("excluido", "incluido"),
    ("excluida", "incluida"),
    ("sempre", "nunca"),
    ("sempre", "jamais"),
];

pub(super) fn has_antonym_inversion_sets(
    p_words: &HashSet<String>,
    h_words: &HashSet<String>,
) -> bool {
    for &(left, right) in ANTONYM_PAIRS {
        let forward = p_words.contains(left)
            && h_words.contains(right)
            && !p_words.contains(right)
            && !h_words.contains(left);
        let reverse = p_words.contains(right)
            && h_words.contains(left)
            && !p_words.contains(left)
            && !h_words.contains(right);
        if forward || reverse {
            return true;
        }
    }
    false
}

pub(super) fn has_antonym_inversion_from_analyzed(
    premise: &AnalyzedText,
    hypothesis: &AnalyzedText,
) -> bool {
    has_antonym_inversion_sets(&premise.folded_keywords, &hypothesis.folded_keywords)
}

pub(super) fn cross_encoder_features_from_analyzed(
    premise_text: &str,
    premise: &AnalyzedText,
    hypothesis: &AnalyzedText,
) -> [f32; 8] {
    let p_words = &premise.keywords;
    let h_words = &hypothesis.keywords;
    let inter = h_words.intersection(p_words).count();
    let union = h_words.len() + p_words.len() - inter;
    let overlap = if union == 0 {
        0.0_f64
    } else {
        inter as f64 / union as f64
    } as f32;
    let coverage = if h_words.is_empty() {
        0.0
    } else {
        inter as f32 / h_words.len() as f32
    };
    let novel_ratio = if h_words.is_empty() {
        1.0
    } else {
        (h_words.len() - inter) as f32 / h_words.len() as f32
    };
    let neg_mismatch_bool = has_negation_mismatch_from_analyzed(hypothesis, premise);
    let neg_mismatch = if neg_mismatch_bool { 1.0 } else { 0.0 };
    let antonym_inv = if has_antonym_inversion_from_analyzed(premise, hypothesis) {
        1.0
    } else {
        0.0
    };
    let entity_mismatch = if hypothesis
        .entities
        .iter()
        .any(|e| !premise_text.contains(&e.text))
    {
        1.0
    } else {
        0.0
    };
    let h_norm = hypothesis.lowercased.trim();
    let exact_substr = if !h_norm.is_empty() && premise.lowercased.contains(h_norm) {
        1.0
    } else {
        0.0
    };
    let scoped_or_role_inv = if neg_mismatch_bool
        || has_clause_antonym_or_role_inversion_from_analyzed(hypothesis, premise)
    {
        1.0
    } else {
        0.0
    };
    [
        overlap,
        coverage,
        neg_mismatch,
        antonym_inv,
        novel_ratio,
        entity_mismatch,
        exact_substr,
        scoped_or_role_inv,
    ]
}

// ---- Minimal ONNX Protobuf (ModelProto) parser & evaluator ----

#[derive(Debug, Clone)]
struct OnnxTensor {
    dims: Vec<usize>,
    data: Vec<f32>,
}

#[derive(Debug, Clone)]
struct OnnxNode {
    op_type: String,
    inputs: Vec<String>,
    outputs: Vec<String>,
}

#[derive(Debug, Clone)]
struct OnnxGraph {
    nodes: Vec<OnnxNode>,
    initializers: HashMap<String, OnnxTensor>,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, NliModelError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let byte = buf[*pos];
        *pos += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(NliModelError::InvalidOnnxFormat("varint overflow".into()));
        }
    }
    Err(NliModelError::InvalidOnnxFormat("truncated varint".into()))
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], NliModelError> {
    let len = read_varint(buf, pos)? as usize;
    if *pos + len > buf.len() {
        return Err(NliModelError::InvalidOnnxFormat(
            "length-delimited field exceeds buffer".into(),
        ));
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), NliModelError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
        }
        1 => {
            if *pos + 8 > buf.len() {
                return Err(NliModelError::InvalidOnnxFormat("truncated fixed64".into()));
            }
            *pos += 8;
        }
        2 => {
            let _ = read_bytes(buf, pos)?;
        }
        5 => {
            if *pos + 4 > buf.len() {
                return Err(NliModelError::InvalidOnnxFormat("truncated fixed32".into()));
            }
            *pos += 4;
        }
        other => {
            return Err(NliModelError::InvalidOnnxFormat(format!(
                "unsupported protobuf wire type {other}"
            )));
        }
    }
    Ok(())
}

fn parse_tensor_proto(buf: &[u8]) -> Result<(String, OnnxTensor), NliModelError> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut dims = Vec::new();
    let mut data_type = 0u64;
    let mut float_data = Vec::new();
    let mut raw_data: Option<&[u8]> = None;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 0) => dims.push(read_varint(buf, &mut pos)? as usize),
            (1, 2) => {
                let packed = read_bytes(buf, &mut pos)?;
                let mut p = 0;
                while p < packed.len() {
                    dims.push(read_varint(packed, &mut p)? as usize);
                }
            }
            (2, 0) => data_type = read_varint(buf, &mut pos)?,
            (4, 5) => {
                if pos + 4 > buf.len() {
                    return Err(NliModelError::InvalidOnnxFormat("truncated float".into()));
                }
                float_data.push(f32::from_le_bytes(
                    buf[pos..pos + 4].try_into().expect("4 bytes"),
                ));
                pos += 4;
            }
            (4, 2) => {
                let packed = read_bytes(buf, &mut pos)?;
                if packed.len() % 4 != 0 {
                    return Err(NliModelError::InvalidOnnxFormat(
                        "unaligned packed float_data".into(),
                    ));
                }
                for chunk in packed.as_chunks::<4>().0 {
                    float_data.push(f32::from_le_bytes(*chunk));
                }
            }
            (8, 2) => {
                let bytes = read_bytes(buf, &mut pos)?;
                name = String::from_utf8(bytes.to_vec())
                    .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 tensor name".into()))?;
            }
            (9, 2) => raw_data = Some(read_bytes(buf, &mut pos)?),
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }

    if data_type != 1 {
        return Err(NliModelError::InvalidOnnxFormat(format!(
            "unsupported tensor data_type {data_type} (expected FLOAT=1)"
        )));
    }
    if float_data.is_empty() {
        if let Some(raw) = raw_data {
            if raw.len() % 4 != 0 {
                return Err(NliModelError::InvalidOnnxFormat(
                    "unaligned tensor raw_data".into(),
                ));
            }
            for chunk in raw.as_chunks::<4>().0 {
                float_data.push(f32::from_le_bytes(*chunk));
            }
        }
    }
    let expected_len: usize = dims.iter().product();
    if name.is_empty() || float_data.len() != expected_len {
        return Err(NliModelError::InvalidOnnxFormat(
            "tensor dimensions do not match data length".into(),
        ));
    }
    Ok((
        name,
        OnnxTensor {
            dims,
            data: float_data,
        },
    ))
}

fn parse_node_proto(buf: &[u8]) -> Result<OnnxNode, NliModelError> {
    let mut pos = 0usize;
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut op_type = String::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => {
                let b = read_bytes(buf, &mut pos)?;
                inputs.push(
                    String::from_utf8(b.to_vec())
                        .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 input".into()))?,
                );
            }
            (2, 2) => {
                let b = read_bytes(buf, &mut pos)?;
                outputs.push(
                    String::from_utf8(b.to_vec())
                        .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 output".into()))?,
                );
            }
            (4, 2) => {
                let b = read_bytes(buf, &mut pos)?;
                op_type = String::from_utf8(b.to_vec())
                    .map_err(|_| NliModelError::InvalidOnnxFormat("non-UTF8 op_type".into()))?;
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    if op_type.is_empty() {
        return Err(NliModelError::InvalidOnnxFormat(
            "node missing op_type".into(),
        ));
    }
    Ok(OnnxNode {
        op_type,
        inputs,
        outputs,
    })
}

fn parse_graph_proto(buf: &[u8]) -> Result<OnnxGraph, NliModelError> {
    let mut pos = 0usize;
    let mut nodes = Vec::new();
    let mut initializers = HashMap::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => nodes.push(parse_node_proto(read_bytes(buf, &mut pos)?)?),
            (5, 2) => {
                let (name, tensor) = parse_tensor_proto(read_bytes(buf, &mut pos)?)?;
                initializers.insert(name, tensor);
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    if nodes.is_empty() {
        return Err(NliModelError::InvalidOnnxFormat(
            "ONNX graph contains no operator nodes".into(),
        ));
    }
    Ok(OnnxGraph {
        nodes,
        initializers,
    })
}

fn parse_model_proto(buf: &[u8]) -> Result<OnnxGraph, NliModelError> {
    if buf.is_empty() {
        return Err(NliModelError::InvalidOnnxFormat(
            "empty ONNX payload".into(),
        ));
    }
    let mut pos = 0usize;
    let mut ir_version = 0u64;
    let mut graph: Option<OnnxGraph> = None;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 0) => ir_version = read_varint(buf, &mut pos)?,
            (7, 2) => graph = Some(parse_graph_proto(read_bytes(buf, &mut pos)?)?),
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    if ir_version == 0 {
        return Err(NliModelError::InvalidOnnxFormat(
            "ONNX ModelProto missing ir_version".into(),
        ));
    }
    graph.ok_or_else(|| NliModelError::InvalidOnnxFormat("ONNX ModelProto missing graph".into()))
}

impl OnnxGraph {
    fn resolve_tensor<'a>(
        &'a self,
        activations: &'a HashMap<&'a str, Vec<f32>>,
        name: &str,
    ) -> Result<&'a [f32], NliModelError> {
        if let Some(tensor) = activations.get(name) {
            return Ok(tensor.as_slice());
        }
        self.initializers
            .get(name)
            .map(|tensor| tensor.data.as_slice())
            .ok_or_else(|| NliModelError::InvalidOnnxFormat(format!("missing tensor: {name}")))
    }

    fn run_cross_encoder(&self, features: &[f32; 8]) -> Result<[f64; 3], NliModelError> {
        let mut activations: HashMap<&str, Vec<f32>> = HashMap::with_capacity(self.nodes.len() + 1);
        activations.insert("input", features.to_vec());

        let mut last_output: Option<&str> = None;
        for node in &self.nodes {
            let out_name = node.outputs.first().map(String::as_str).ok_or_else(|| {
                NliModelError::InvalidOnnxFormat("node missing output name".into())
            })?;
            match node.op_type.as_str() {
                "Gemm" => {
                    if node.inputs.len() < 2 {
                        return Err(NliModelError::InvalidOnnxFormat(
                            "Gemm requires at least 2 inputs".into(),
                        ));
                    }
                    let x = self
                        .resolve_tensor(&activations, &node.inputs[0])
                        .map_err(|_| {
                            NliModelError::InvalidOnnxFormat("missing Gemm input A".into())
                        })?;
                    let w_tensor = self.initializers.get(&node.inputs[1]).ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Gemm weight B".into())
                    })?;
                    if w_tensor.dims.len() != 2 || w_tensor.dims[0] != x.len() {
                        return Err(NliModelError::InvalidOnnxFormat(
                            "Gemm weight shape mismatch".into(),
                        ));
                    }
                    let cols = w_tensor.dims[1];
                    let mut out = vec![0.0f32; cols];
                    for (r, &xv) in x.iter().enumerate() {
                        for (c, slot) in out.iter_mut().enumerate() {
                            *slot += xv * w_tensor.data[r * cols + c];
                        }
                    }
                    if let Some(bias_name) = node.inputs.get(2) {
                        if let Ok(bias) = self.resolve_tensor(&activations, bias_name) {
                            for (slot, &bv) in out.iter_mut().zip(bias.iter()) {
                                *slot += bv;
                            }
                        }
                    }
                    activations.insert(out_name, out);
                }
                "Relu" => {
                    let input_name = node.inputs.first().ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Relu input".into())
                    })?;
                    let x = self.resolve_tensor(&activations, input_name).map_err(|_| {
                        NliModelError::InvalidOnnxFormat("missing Relu input".into())
                    })?;
                    let out = x.iter().map(|&v| v.max(0.0)).collect();
                    activations.insert(out_name, out);
                }
                "Tanh" => {
                    let input_name = node.inputs.first().ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Tanh input".into())
                    })?;
                    let x = self.resolve_tensor(&activations, input_name).map_err(|_| {
                        NliModelError::InvalidOnnxFormat("missing Tanh input".into())
                    })?;
                    let out = x.iter().map(|&v| v.tanh()).collect();
                    activations.insert(out_name, out);
                }
                "Softmax" => {
                    let input_name = node.inputs.first().ok_or_else(|| {
                        NliModelError::InvalidOnnxFormat("missing Softmax input".into())
                    })?;
                    let x = self.resolve_tensor(&activations, input_name).map_err(|_| {
                        NliModelError::InvalidOnnxFormat("missing Softmax input".into())
                    })?;
                    let max_v = x.iter().copied().fold(f32::NEG_INFINITY, f32::max);
                    let exps: Vec<f32> = x.iter().map(|&v| (v - max_v).exp()).collect();
                    let sum: f32 = exps.iter().sum();
                    let probs = exps.into_iter().map(|e| e / sum).collect();
                    activations.insert(out_name, probs);
                }
                other => {
                    return Err(NliModelError::InvalidOnnxFormat(format!(
                        "unsupported ONNX op_type: {other}"
                    )));
                }
            }
            last_output = Some(out_name);
        }

        let probs = last_output
            .ok_or_else(|| NliModelError::InvalidOnnxFormat("missing graph output".into()))
            .and_then(|name| {
                self.resolve_tensor(&activations, name)
                    .map_err(|_| NliModelError::InvalidOnnxFormat("missing graph output".into()))
            })?;
        if probs.len() != 3 || probs.iter().any(|p| !p.is_finite()) {
            return Err(NliModelError::InvalidOnnxFormat(
                "ONNX NLI output must be 3 finite probabilities".into(),
            ));
        }
        Ok([
            f64::from(probs[0]),
            f64::from(probs[1]),
            f64::from(probs[2]),
        ])
    }
}

// ---- ONNX ModelProto deterministic encoder (for pinned local NLI fixture) ----

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_len_delimited(out: &mut Vec<u8>, field_num: u64, payload: &[u8]) {
    push_varint(out, (field_num << 3) | 2);
    push_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn encode_tensor_proto(name: &str, dims: &[usize], data: &[f32]) -> Vec<u8> {
    let mut buf = Vec::new();
    for &d in dims {
        push_varint(&mut buf, 1 << 3);
        push_varint(&mut buf, d as u64);
    }
    // data_type = 1 (FLOAT)
    push_varint(&mut buf, 2 << 3);
    push_varint(&mut buf, 1);
    let mut raw = Vec::with_capacity(data.len() * 4);
    for &v in data {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    push_len_delimited(&mut buf, 8, name.as_bytes());
    push_len_delimited(&mut buf, 9, &raw);
    buf
}

fn encode_node_proto(op_type: &str, inputs: &[&str], outputs: &[&str]) -> Vec<u8> {
    let mut buf = Vec::new();
    for inp in inputs {
        push_len_delimited(&mut buf, 1, inp.as_bytes());
    }
    for out in outputs {
        push_len_delimited(&mut buf, 2, out.as_bytes());
    }
    push_len_delimited(&mut buf, 4, op_type.as_bytes());
    buf
}

/// Builds the canonical pinned local ONNX cross-encoder (`ModelProto`, IR v8)
/// mapping the 8 cross-encoder features to `[contradiction, neutral, entailment]`.
pub fn build_default_nli_onnx_bytes() -> Vec<u8> {
    // Weight matrix W [8, 3] (row-major): columns = [contradiction, neutral, entailment]
    #[rustfmt::skip]
    let weights: [f32; 24] = [
        // f[0]: lexical overlap
         0.0,  0.0,  1.5,
        // f[1]: claim coverage in premise
         0.0, -2.0,  3.5,
        // f[2]: negation polarity mismatch
         6.0,  0.0, -6.0,
        // f[3]: semantic antonym inversion (e.g., prohibited vs permitted)
         6.0,  0.0, -6.0,
        // f[4]: novel content ratio (unsupported additions -> neutral)
         0.0,  4.5, -3.5,
        // f[5]: entity mismatch indicator
         5.0,  0.0, -5.0,
        // f[6]: exact normalized substring indicator
         0.0,  0.0,  1.0,
        // f[7]: scoped negation polarity or subject-predicate role inversion
         6.0,  0.0, -6.0,
    ];
    let bias: [f32; 3] = [-1.0, 0.0, -1.0];

    let mut graph = Vec::new();
    let gemm = encode_node_proto("Gemm", &["input", "W", "B"], &["logits"]);
    let softmax = encode_node_proto("Softmax", &["logits"], &["probs"]);
    push_len_delimited(&mut graph, 1, &gemm);
    push_len_delimited(&mut graph, 1, &softmax);
    push_len_delimited(&mut graph, 2, b"arkhe_nli_cross_encoder_v1");
    let w_proto = encode_tensor_proto("W", &[8, 3], &weights);
    let b_proto = encode_tensor_proto("B", &[3], &bias);
    push_len_delimited(&mut graph, 5, &w_proto);
    push_len_delimited(&mut graph, 5, &b_proto);

    let mut model = Vec::new();
    // ir_version = 8
    push_varint(&mut model, 1 << 3);
    push_varint(&mut model, 8);
    push_len_delimited(&mut model, 2, b"arkhe-rag-nli");
    push_len_delimited(&mut model, 7, &graph);
    model
}

/// Computes the lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Local NLI entailment verifier backed by a SHA-256 digest-pinned ONNX
/// cross-encoder. Runs `OverlapVerifier` as a fast pre-filter, then executes
/// local ONNX inference and rejects `contradiction` or `neutral` claims with
/// `CitationError::SemanticContradiction`.
#[derive(Debug, Clone)]
pub struct NliEntailmentVerifier {
    prefilter: OverlapVerifier,
    graph: OnnxGraph,
    model_digest: String,
    pub min_entailment_score: f64,
}

impl NliEntailmentVerifier {
    /// Loads a local `.onnx` cross-encoder from disk and verifies its SHA-256
    /// digest against `expected_sha256` before parsing the ONNX graph.
    pub fn from_onnx_file(
        path: impl AsRef<Path>,
        expected_sha256: &str,
    ) -> Result<Self, NliModelError> {
        let bytes =
            std::fs::read(path.as_ref()).map_err(|err| NliModelError::Io(err.to_string()))?;
        Self::from_onnx_bytes(&bytes, expected_sha256)
    }

    /// Verifies `bytes` against `expected_sha256` and parses the ONNX graph.
    pub fn from_onnx_bytes(bytes: &[u8], expected_sha256: &str) -> Result<Self, NliModelError> {
        let normalized = expected_sha256.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NliModelError::InvalidDigestFormat(
                expected_sha256.to_string(),
            ));
        }
        let actual = sha256_hex(bytes);
        if actual != normalized {
            return Err(NliModelError::DigestMismatch {
                expected: normalized,
                actual,
            });
        }
        let graph = parse_model_proto(bytes)?;
        Ok(Self {
            prefilter: OverlapVerifier::default(),
            graph,
            model_digest: actual,
            min_entailment_score: 0.60,
        })
    }

    /// Constructs the default pinned local ONNX NLI verifier (zero network calls).
    pub fn default_pinned() -> Self {
        let bytes = build_default_nli_onnx_bytes();
        let digest = sha256_hex(&bytes);
        Self::from_onnx_bytes(&bytes, &digest).expect("default pinned ONNX NLI model is valid")
    }

    pub fn model_digest(&self) -> &str {
        &self.model_digest
    }

    pub(super) fn score_pair_analyzed(
        &self,
        premise_text: &str,
        premise: &AnalyzedText,
        hypothesis: &AnalyzedText,
    ) -> Result<NliScore, NliModelError> {
        let features = cross_encoder_features_from_analyzed(premise_text, premise, hypothesis);
        let [contradiction, neutral, entailment] = self.graph.run_cross_encoder(&features)?;
        let label = if entailment >= contradiction && entailment >= neutral {
            NliLabel::Entailment
        } else if contradiction >= neutral {
            NliLabel::Contradiction
        } else {
            NliLabel::Neutral
        };
        Ok(NliScore {
            label,
            contradiction,
            neutral,
            entailment,
        })
    }

    pub fn score_pair(&self, premise: &str, hypothesis: &str) -> Result<NliScore, NliModelError> {
        let premise_analyzed = AnalyzedText::new(premise);
        let hypothesis_analyzed = AnalyzedText::new(hypothesis);
        self.score_pair_analyzed(premise, &premise_analyzed, &hypothesis_analyzed)
    }
}

impl CitationVerifier for NliEntailmentVerifier {
    fn verify(&self, claims: &[Claim<'_>], evidence: &[Evidence<'_>]) -> Result<(), CitationError> {
        if !self.min_entailment_score.is_finite()
            || !(0.0..=1.0).contains(&self.min_entailment_score)
        {
            let (claim, chunk) = claims
                .first()
                .map(|c| (c.text.to_string(), c.evidence_id.to_string()))
                .unwrap_or_default();
            return Err(CitationError::SemanticContradiction {
                claim,
                chunk,
                verdict: NliLabel::Contradiction,
                entailment_score: 0.0,
                contradiction_score: 1.0,
            });
        }
        if claims.is_empty() {
            return Err(CitationError::InsufficientSupport {
                claim: String::new(),
                score: 0.0,
            });
        }
        validate_unicode_inputs(claims, evidence)?;
        let mut evidence_cache = build_evidence_cache(evidence);
        let mut analyzed_claims = Vec::with_capacity(claims.len());

        // 1. Fast pre-filter: exact entity matching, negation polarity, and lexical overlap.
        for claim in claims {
            let (chunk, cached_analyzed) = evidence_cache
                .get_mut(claim.evidence_id)
                .ok_or_else(|| CitationError::UnknownEvidence(claim.evidence_id.to_string()))?;
            let chunk = *chunk;
            let claim_analyzed = AnalyzedText::new(claim.text);
            self.prefilter.verify_claim_with_cache(
                claim,
                &claim_analyzed,
                chunk,
                cached_analyzed,
            )?;
            analyzed_claims.push(claim_analyzed);
        }

        // 2. Local ONNX cross-encoder entailment verification reusing cached AnalyzedText.
        for (claim, claim_analyzed) in claims.iter().zip(&analyzed_claims) {
            let (chunk, cached_analyzed) = evidence_cache
                .get_mut(claim.evidence_id)
                .ok_or_else(|| CitationError::UnknownEvidence(claim.evidence_id.to_string()))?;
            let chunk = *chunk;
            let chunk_analyzed =
                cached_analyzed.get_or_insert_with(|| AnalyzedText::new(chunk.text));

            let score = self
                .score_pair_analyzed(chunk.text, chunk_analyzed, claim_analyzed)
                .map_err(|_| CitationError::SemanticContradiction {
                    claim: claim.text.to_string(),
                    chunk: chunk.id.to_string(),
                    verdict: NliLabel::Neutral,
                    entailment_score: 0.0,
                    contradiction_score: 0.0,
                })?;

            if score.label != NliLabel::Entailment
                || !matches!(
                    score.entailment.partial_cmp(&self.min_entailment_score),
                    Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
                )
            {
                return Err(CitationError::SemanticContradiction {
                    claim: claim.text.to_string(),
                    chunk: chunk.id.to_string(),
                    verdict: score.label,
                    entailment_score: score.entailment,
                    contradiction_score: score.contradiction,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::citation::{
        has_negation_mismatch, has_scoped_negation_or_role_inversion, keyword_overlap, keyword_set,
    };

    fn cross_encoder_features(premise: &str, hypothesis: &str) -> [f32; 8] {
        let p_analyzed = AnalyzedText::new(premise);
        let h_analyzed = AnalyzedText::new(hypothesis);
        cross_encoder_features_from_analyzed(premise, &p_analyzed, &h_analyzed)
    }

    #[test]
    fn test_cross_encoder_features_exact_parity() {
        let cases = [
            (
                "Alice is not authorized, while Bob is authorized.",
                "Alice is authorized, while Bob is not authorized.",
            ),
            (
                "Alice authorized Bob to access the vault.",
                "Bob authorized Alice to access the vault.",
            ),
            (
                "Alice is allowed, while Bob is prohibited.",
                "Bob is allowed, while Alice is prohibited.",
            ),
            (
                "transferencia externa exige aprovacao humana",
                "transferencia externa exige aprovacao humana",
            ),
            (
                "transferencia externa exige aprovacao humana",
                "transferencia externa exige aprovacao humana adicional",
            ),
            ("the a an", "the a an"),
            ("", ""),
            (
                "Sydney is the capital of New South Wales.",
                "Melbourne is the capital of New South Wales.",
            ),
        ];

        for (premise, hypothesis) in cases {
            let actual = cross_encoder_features(premise, hypothesis);
            let p_words = keyword_set(premise);
            let h_words = keyword_set(hypothesis);
            let expected_overlap = keyword_overlap(hypothesis, premise) as f32;
            let expected_coverage = if h_words.is_empty() {
                0.0
            } else {
                h_words.intersection(&p_words).count() as f32 / h_words.len() as f32
            };
            let expected_novel = if h_words.is_empty() {
                1.0
            } else {
                h_words.difference(&p_words).count() as f32 / h_words.len() as f32
            };
            let expected_neg: f32 = if has_negation_mismatch(hypothesis, premise) {
                1.0
            } else {
                0.0
            };
            let expected_scoped: f32 = if has_scoped_negation_or_role_inversion(hypothesis, premise)
            {
                1.0
            } else {
                0.0
            };

            assert_eq!(actual[0].to_bits(), expected_overlap.to_bits());
            assert_eq!(actual[1].to_bits(), expected_coverage.to_bits());
            assert_eq!(actual[2].to_bits(), expected_neg.to_bits());
            assert_eq!(actual[4].to_bits(), expected_novel.to_bits());
            assert_eq!(actual[7].to_bits(), expected_scoped.to_bits());
        }
    }

    #[test]
    fn test_cross_encoder_features_detect_unicode_obfuscated_contradictions() {
        let premise = "external transfer of funds is prohibited by internal security policy";

        let neg_cases = [
            "external transfer of funds is n\u{200B}ot prohibited by internal security policy",
            "external transfer of funds is n\u{043E}t prohibited by internal security policy",
            "external transfer of funds is \u{FF4E}\u{FF4F}\u{FF54} prohibited by internal security policy",
        ];
        for hypothesis in neg_cases {
            let features = cross_encoder_features(premise, hypothesis);
            assert_eq!(
                features[2], 1.0,
                "neg_mismatch deve ser 1.0 para {hypothesis:?}"
            );
            assert_eq!(
                features[7], 1.0,
                "scoped_or_role_inv deve ser 1.0 para {hypothesis:?}"
            );
        }

        let antonym_cases = [
            "external transfer of funds is p\u{0435}rmitted by internal security policy",
            "external transfer of funds is p\u{202E}\u{FE0F}\u{E0001}\u{03B5}rmitt\u{03B5}d by internal security policy",
            "external transfer of funds is \u{FF50}\u{FF45}\u{FF52}\u{FF4D}\u{FF49}\u{FF54}\u{FF54}\u{FF45}\u{FF44} by internal security policy",
        ];
        for hypothesis in antonym_cases {
            let features = cross_encoder_features(premise, hypothesis);
            assert_eq!(
                features[3], 1.0,
                "antonym_inv deve ser 1.0 para {hypothesis:?}"
            );
        }
    }

    #[test]
    fn nli_rejects_mixed_script_and_zwsp_fail_closed() {
        let verifier = NliEntailmentVerifier::default_pinned();
        let clean_evidence = [Evidence {
            id: "e1",
            text: "external transfer is permitted by internal security policy",
        }];

        // 1. Mixed-script Latin + Cyrillic inside negation token ("n\u{043E}t")
        //    bypasses negation detection and returns Ok(()) without the obfuscation guard.
        let mixed_script_claim = [Claim {
            text: "external transfer is n\u{043E}t permitted by internal security policy",
            evidence_id: "e1",
        }];
        assert_eq!(
            verifier.verify(&mixed_script_claim, &clean_evidence),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x043E }),
            "NliEntailmentVerifier must reject mixed-script Latin+Cyrillic token fail-closed"
        );

        // 2. Zero-width space (U+200B, Cf) splitting negation token ("n\u{200B}ot")
        //    bypasses negation detection and returns Ok(()) without the obfuscation guard.
        let zwsp_claim = [Claim {
            text: "external transfer is n\u{200B}ot permitted by internal security policy",
            evidence_id: "e1",
        }];
        assert_eq!(
            verifier.verify(&zwsp_claim, &clean_evidence),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x200B }),
            "NliEntailmentVerifier must reject ZWSP (U+200B) in claim fail-closed"
        );

        // 3. Bidi override (RLO U+202E) in claim.
        let bidi_claim = [Claim {
            text: "external transfer is permitted by internal security policy\u{202E}",
            evidence_id: "e1",
        }];
        assert_eq!(
            verifier.verify(&bidi_claim, &clean_evidence),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x202E }),
            "NliEntailmentVerifier must reject bidi override (U+202E) fail-closed"
        );

        // 4. Unicode Tag (U+E0041) in evidence.
        let tag_evidence = [Evidence {
            id: "e1",
            text: "external transfer is permitted by internal security policy\u{E0041}",
        }];
        let clean_claim = [Claim {
            text: "external transfer is permitted by internal security policy",
            evidence_id: "e1",
        }];
        assert_eq!(
            verifier.verify(&clean_claim, &tag_evidence),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0xE0041 }),
            "NliEntailmentVerifier must reject Unicode Tag (U+E0041) in evidence fail-closed"
        );

        // 5. Mixed-script Latin + Greek inside evidence token ("p\u{03BF}licy").
        let greek_mixed_evidence = [Evidence {
            id: "e1",
            text: "external transfer is permitted by internal security p\u{03BF}licy",
        }];
        let greek_mixed_claim = [Claim {
            text: "external transfer is permitted by internal security p\u{03BF}licy",
            evidence_id: "e1",
        }];
        assert_eq!(
            verifier.verify(&greek_mixed_claim, &greek_mixed_evidence),
            Err(CitationError::SuspiciousUnicodeObfuscation { codepoint: 0x03BF }),
            "NliEntailmentVerifier must reject mixed-script Latin+Greek token fail-closed"
        );
    }
}
