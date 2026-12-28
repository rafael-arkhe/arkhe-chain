//! Extração lexical de features, trigramas empacotados em 21 bits e tokenização de pares
//! `(query, documento)` para o reranker cross-encoder ONNX (`cross-encoder-onnx`).
//!
//! Contrato de interface (Commit 1 — Guardrail #3): congela a superfície `pub` / `pub(crate)`
//! antes da movimentação integral da implementação de `onnx_reranker.rs`.

#[allow(unused_imports)]
pub use crate::onnx_reranker::{extract_pair_features, CROSS_ENCODER_FEATURE_DIM};

#[allow(unused_imports)]
pub(crate) use crate::onnx_reranker::{
    encode_token_pairs, extract_pair_features_prepared,
    extract_pair_features_prepared_with_scratch, EncodedTokenBatch, FeatureScratch, PreparedQuery,
};
