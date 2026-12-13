//! Submissão canônica de ações protegidas dos binários auxiliares (`arkhe-capability-broker`,
//! `arkhe-solana-swap-gateway`, `arkhe-ap2-role`) ao pipeline governado do `arkhe-runtime`
//! por meio da crate compartilhada `arkhe-runtime-client`.

use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_runtime_client::{
    ArkheRuntimeClient, ProposedWork, RuntimeClientError, WorkExecutionResponse,
};

/// Configuração opcional para encaminhamento de ações protegidas ao `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct CanonicalRuntimeSubmissionConfig {
    pub runtime_url: String,
    pub runtime_token: Option<String>,
    pub actor: String,
}

impl CanonicalRuntimeSubmissionConfig {
    /// Resolve configuração via flags CLI com fallback para `ARKHE_RUNTIME_URL`,
    /// `ARKHE_RUNTIME_TOKEN` e `ARKHE_ACTOR`.
    #[must_use]
    pub fn from_cli_or_env(
        runtime_url: Option<String>,
        runtime_token: Option<String>,
        default_actor: &str,
    ) -> Option<Self> {
        let url = runtime_url
            .or_else(|| std::env::var("ARKHE_RUNTIME_URL").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let token = runtime_token
            .or_else(|| std::env::var("ARKHE_RUNTIME_TOKEN").ok())
            .or_else(|| std::env::var("ARKHE_API_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let actor = std::env::var("ARKHE_ACTOR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_actor.to_string());
        Some(Self {
            runtime_url: url,
            runtime_token: token,
            actor,
        })
    }

    /// Constrói um [`CanonicalPipelineClient`] a partir desta configuração.
    pub fn build_client(&self) -> Result<CanonicalPipelineClient, RuntimeClientError> {
        let client = ArkheRuntimeClient::new(self.runtime_url.clone(), self.runtime_token.clone())?;
        Ok(CanonicalPipelineClient {
            client,
            actor: self.actor.clone(),
        })
    }
}

/// Cliente fino usado pelos binários em `src/bin/` para submeter ações protegidas
/// ao pipeline canônico `POST /v1/work` (`Runtime::execute_governed_agi_pipeline`).
#[derive(Debug, Clone)]
pub struct CanonicalPipelineClient {
    client: ArkheRuntimeClient,
    actor: String,
}

impl CanonicalPipelineClient {
    /// Cria um novo cliente canônico apontando para o `arkhe-runtime`.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        actor: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        let client = ArkheRuntimeClient::new(base_url, bearer_token)?;
        Ok(Self {
            client,
            actor: actor.into(),
        })
    }

    /// Retorna o cliente subjacente `ArkheRuntimeClient`.
    #[must_use]
    pub fn inner(&self) -> &ArkheRuntimeClient {
        &self.client
    }

    /// Submete uma ação protegida tipada ao endpoint canônico `/v1/work`.
    pub async fn submit_protected_action(
        &self,
        capability: &str,
        action_summary: &str,
        trust_anchor: Option<&str>,
    ) -> Result<WorkExecutionResponse, RuntimeClientError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let work = ProposedWork::from_prompt(
            self.actor.clone(),
            action_summary,
            capability,
            trust_anchor,
            now,
        );
        self.client.submit_work(&work).await
    }
}
