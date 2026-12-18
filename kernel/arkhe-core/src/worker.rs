use crate::agi_params_digest::{COMPILED_AGI_ABI_VERSION, COMPILED_AGI_PARAMS_DIGEST};
use crate::Digest32;
use serde::{Deserialize, Serialize};

/// Identificador canônico do backend de verificação formal que emitiu um
/// [`FormalInvariantProofRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantBackendId {
    /// Backend Rust puro (`arkhe-verify-core`, `#![forbid(unsafe_code)]`, compatível com WASM).
    VerifyCore,
    /// Backend FFI nativo Lean 4 (`arkhe-agi-lean-bridge`).
    LeanFfi,
    /// Modo de auditoria diferencial executando `VerifyCore` e `LeanFfi` com paridade estrita.
    DualParity,
}

impl InvariantBackendId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifyCore => "verify_core",
            Self::LeanFfi => "lean_ffi",
            Self::DualParity => "dual_parity",
        }
    }
}

/// Referência determinística de atestação formal vinculada a um [`WorkerExecutionRecord`]
/// ou `GateDecision`. Não concede autoridade de assinatura a crates de cognição.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalInvariantProofRef {
    /// Digest BLAKE3 canônico dos 26 parâmetros de `formal/agi_params.json`.
    pub params_digest: Digest32,
    /// Versão da ABI formal executada (deve coincidir com `COMPILED_AGI_ABI_VERSION`).
    pub abi_version: u64,
    /// Código determinístico de veredito (`0` = `CODE_OK`; qualquer outro valor falha fechado).
    pub verdict_code: u8,
    /// Backend formal responsável pela verificação.
    pub backend_id: InvariantBackendId,
    /// Identificador estável do invariante verificado (ex.: `validate_state`, `validate_causal_intervention`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub check_kind: String,
}

/// Alias semântico para [`FormalInvariantProofRef`] em contextos de atestação de portões.
pub type FormalInvariantAttestation = FormalInvariantProofRef;

impl FormalInvariantProofRef {
    /// Valida em modo fail-closed que a referência corresponde ao `params_digest` compilado,
    /// à `abi_version` compilada e ao veredito `CODE_OK` (`0`).
    pub fn validate_against_compiled_pins(&self) -> Result<(), &'static str> {
        if self.params_digest != COMPILED_AGI_PARAMS_DIGEST {
            return Err("stale or mismatched formal invariant params_digest");
        }
        if self.abi_version != COMPILED_AGI_ABI_VERSION {
            return Err("mismatched formal invariant abi_version");
        }
        if self.verdict_code != 0 {
            return Err("non-zero formal invariant verdict_code");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerExecutionRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<ClassificationBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<CognitiveOperation>,
    pub module_id: String,
    pub module_version: String,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
    pub evidence_refs: Vec<Digest32>,
    #[serde(default, deserialize_with = "deserialize_confidence_bps")]
    pub confidence_bps: Option<u16>,
    pub uncertainty_note: Option<String>,
    pub execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_invariant_proof: Option<FormalInvariantProofRef>,
}

fn deserialize_confidence_bps<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u16>, D::Error> {
    let value = Option::<u16>::deserialize(deserializer)?;
    if value.is_some_and(|bps| bps > 10000) {
        return Err(serde::de::Error::custom("confidence_bps exceeds 10000"));
    }
    Ok(value)
}

/// Signed, typed bindings. Hashes identify content; admission establishes provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassificationBinding {
    pub classification_digest: Digest32,
    pub policy_digest: Digest32,
}

impl WorkerExecutionRecord {
    pub fn digest(&self) -> Digest32 {
        crate::CanonicalEncode::object_digest(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CognitiveOperation {
    Decide,
    Analyze,
    Execute,
}
