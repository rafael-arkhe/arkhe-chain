//! Harness de falsificação de invariantes do Arkhe.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvariantId {
    I01,
    I02,
    I03,
    I04,
    I05,
    I06,
    I07,
    I08,
    I09,
    I10,
}

impl InvariantId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::I01 => "I-01 — Chunk íntegro",
            Self::I02 => "I-02 — Manifesto verificável",
            Self::I03 => "I-03 — Recibo AFiR",
            Self::I04 => "I-04 — MMR append-only",
            Self::I05 => "I-05 — Auditoria offline",
            Self::I06 => "I-06 — Vínculo ao dispositivo",
            Self::I07 => "I-07 — Governança humana",
            Self::I08 => "I-08 — Reward por prova",
            Self::I09 => "I-09 — Evidência chain-agnostic",
            Self::I10 => "I-10 — Papéis disjuntos",
        }
    }

    pub fn roadmap_phase(&self) -> &'static str {
        match self {
            Self::I01 => "F1",
            Self::I02 => "F1",
            Self::I03 => "F3",
            Self::I04 => "F3",
            Self::I05 => "F4",
            Self::I06 => "F3",
            Self::I07 => "F5",
            Self::I08 => "F5",
            Self::I09 => "F1/F4",
            Self::I10 => "F5",
        }
    }
}

/// Resultado da execução de um teste com falsificador
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalsifierResult {
    pub invariant: InvariantId,
    pub valid_passed: bool,
    pub falsifier_rejected: bool,
    pub passed: bool,
    pub details: String,
}

impl FalsifierResult {
    pub fn evaluate(
        invariant: InvariantId,
        valid_passed: bool,
        falsifier_rejected: bool,
        details: impl Into<String>,
    ) -> Self {
        // Regra fail-closed: só passa se a prova válida passar E o caso mutado/falsificado for rejeitado
        let passed = valid_passed && falsifier_rejected;
        Self {
            invariant,
            valid_passed,
            falsifier_rejected,
            passed,
            details: details.into(),
        }
    }
}
