//! Adaptador local ONNX/NLI para verificação de implicação semântica de citações
//! (AKG-CITE-0001 / AKG-CITE-0002).
//!
//! Congela o contrato público do submódulo `citation_nli` antes da extração da
//! implementação do parser/encoder protobuf ONNX e de `NliEntailmentVerifier`.

#[allow(unused_imports)]
pub use super::{
    build_default_nli_onnx_bytes, sha256_hex, CitationVerifier, NliEntailmentVerifier, NliLabel,
    NliModelError, NliScore,
};
