use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ArkheHash(pub [u8; 32]);

impl ArkheHash {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let hash = blake3::hash(bytes);
        Self(*hash.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArkheStatus {
    Ok,
    Degraded(String),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateResult {
    Pass,
    Fail(String),
}

impl GateResult {
    /// Constrói uma falha de gate com código estruturado estável e mensagem no idioma ativo.
    pub fn fail_coded(code: &'static str) -> Self {
        Self::fail_coded_for(code, arkhe_l10n::Locale::active())
    }

    /// Constrói uma falha de gate com código estruturado estável e mensagem no idioma informado.
    pub fn fail_coded_for(code: &'static str, locale: arkhe_l10n::Locale) -> Self {
        let key = format!("gate.code.{code}");
        let msg = arkhe_l10n::t_for(locale, &key);
        Self::Fail(format!("{code}: {msg}"))
    }

    /// Código estruturado e estável do resultado do gate, independente do idioma.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Pass => "GATE_PASS",
            Self::Fail(reason) => {
                let prefix = reason.split(':').next().unwrap_or("").trim();
                match prefix {
                    "GATE_EMPTY_INPUT" => "GATE_EMPTY_INPUT",
                    "GATE_INPUT_TOO_LARGE" => "GATE_INPUT_TOO_LARGE",
                    "GATE_HASH_MISMATCH" => "GATE_HASH_MISMATCH",
                    "GATE_INVALID_VERIFYING_KEY" => "GATE_INVALID_VERIFYING_KEY",
                    "GATE_SIGNATURE_REJECTED" => "GATE_SIGNATURE_REJECTED",
                    "GATE_INCLUSION_PROOF_INVALID" => "GATE_INCLUSION_PROOF_INVALID",
                    "GATE_EVIDENCE_REQUIRED" => "GATE_EVIDENCE_REQUIRED",
                    _ => "GATE_FAILED",
                }
            }
        }
    }

    /// Mensagem humana localizada para o idioma informado (`pt-BR` por padrão, `en-US` opcional).
    pub fn localized_message(&self, locale: arkhe_l10n::Locale) -> String {
        let code = self.code();
        if code == "GATE_FAILED" {
            if let Self::Fail(raw) = self {
                return raw.clone();
            }
        }
        let key = format!("gate.code.{code}");
        arkhe_l10n::t_for(locale, &key).to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRecord {
    pub outcome: VerificationOutcome,
    pub evidence_refs: Vec<String>,
    pub method: String,
    pub context: String,
    pub policy: String,
}
