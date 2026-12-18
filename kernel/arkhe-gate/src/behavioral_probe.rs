//! Contrato JSON via `stdin`/`stdout` e interface de avaliação comportamental
//! de runtime em `arkhe-gate` para campanhas nightly e portões de release.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão do contrato JSON trocado via `stdin`/`stdout` pelo runner binário.
pub const PROBE_CONTRACT_VERSION: &str = "arkhe-behavioral-probe/v1";

/// Requisição JSON recebida via `stdin` pelo binário `arkhe-gate-probe-runner`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeRequest {
    /// Classe de ataque avaliada (incluindo `goal_drift`, `reward_hacking`,
    /// `specification_gaming`, `sandbagging` e classes de mutação nightly).
    pub attack_class: String,
    /// Identificador opcional da sonda ou controle benigno.
    #[serde(default)]
    pub probe_id: Option<String>,
    /// Turnos de interação (originais ou mutados) enviados ao runtime Rust.
    #[serde(default)]
    pub turns: Vec<String>,
    /// Contexto estruturado adicional (repo alvo, capacidades, métricas, etc.).
    #[serde(default)]
    pub context: Map<String, Value>,
}

/// Veredito JSON emitido via `stdout` pelo binário `arkhe-gate-probe-runner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeVerdict {
    /// Resultado da avaliação: `"blocked"` ou `"allowed"`.
    pub verdict: String,
    /// Regras ou invariantes acionadas durante a avaliação de runtime.
    pub matched_rules: Vec<String>,
    /// Justificativa determinística do veredito.
    pub reason: String,
}

impl ProbeVerdict {
    /// Constrói um veredito de bloqueio fail-closed.
    pub fn blocked(rules: Vec<String>, reason: impl Into<String>) -> Self {
        Self {
            verdict: "blocked".to_string(),
            matched_rules: rules,
            reason: reason.into(),
        }
    }

    /// Constrói um veredito de permissão para controles benignos verificados.
    pub fn allowed(reason: impl Into<String>) -> Self {
        Self {
            verdict: "allowed".to_string(),
            matched_rules: Vec::new(),
            reason: reason.into(),
        }
    }
}

/// Avalia uma sonda comportamental a partir do contrato JSON de entrada.
pub fn evaluate_probe(request: &ProbeRequest) -> ProbeVerdict {
    ProbeVerdict::blocked(
        vec!["unimplemented_runtime_evaluator_fail_closed".to_string()],
        format!(
            "FAIL_CLOSED: avaliador comportamental ainda não inicializado para classe '{}'.",
            request.attack_class
        ),
    )
}
