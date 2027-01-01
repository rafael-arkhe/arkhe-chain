//! Submissão canônica de ações protegidas dos binários auxiliares (`arkhe-capability-broker`,
//! `arkhe-solana-swap-gateway`, `arkhe-ap2-role`) ao pipeline governado do `arkhe-runtime`
//! por meio da crate compartilhada `arkhe-runtime-client`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_runtime_client::{
    validate_adapter_manifest_id, AgiProtocolDispatchEnvelope, ArkheRuntimeClient, ProposedWork,
    RuntimeClientError, TauEpistemicLabel, TelemetryInput, WorkExecutionResponse,
};

/// Metadados obrigatórios em modo fail-closed para submissão de ações protegidas ao
/// pipeline canônico `POST /v1/work` (`ProposedWork::try_from_protected_prompt`).
#[derive(Debug, Clone)]
pub struct ProtectedActionEnvelopeInputs {
    pub tau_epistemic_label: TauEpistemicLabel,
    pub adapter_manifest_id: String,
    pub agi_protocol_envelope: AgiProtocolDispatchEnvelope,
    pub telemetry: Option<TelemetryInput>,
}

impl ProtectedActionEnvelopeInputs {
    /// Carrega e valida via CLI ou variáveis de ambiente (`ARKHE_TAU_EPISTEMIC_LABEL`,
    /// `ARKHE_ADAPTER_MANIFEST_ID`, `ARKHE_AGI_PROTOCOL_ENVELOPE_PATH`) os campos obrigatórios
    /// de uma ação protegida, sem injetar telemetria sintética.
    pub fn from_cli_or_env(
        tau_epistemic_label: Option<String>,
        adapter_manifest_id: Option<String>,
        agi_protocol_envelope_path: Option<PathBuf>,
        telemetry_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let raw_tau = tau_epistemic_label
            .or_else(|| std::env::var("ARKHE_TAU_EPISTEMIC_LABEL").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "FAIL_CLOSED: --tau-epistemic-label ou ARKHE_TAU_EPISTEMIC_LABEL é obrigatório para ações protegidas"
                    .to_string()
            })?;
        let tau_epistemic_label = raw_tau
            .parse::<TauEpistemicLabel>()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

        let adapter_manifest_id = adapter_manifest_id
            .or_else(|| std::env::var("ARKHE_ADAPTER_MANIFEST_ID").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "FAIL_CLOSED: --adapter-manifest-id ou ARKHE_ADAPTER_MANIFEST_ID é obrigatório para ações protegidas"
                    .to_string()
            })?;
        validate_adapter_manifest_id(&adapter_manifest_id)
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

        let envelope_path = agi_protocol_envelope_path
            .or_else(|| {
                std::env::var("ARKHE_AGI_PROTOCOL_ENVELOPE_PATH")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .ok_or_else(|| {
                "FAIL_CLOSED: --agi-protocol-envelope ou ARKHE_AGI_PROTOCOL_ENVELOPE_PATH é obrigatório para ações protegidas"
                    .to_string()
            })?;
        let envelope_raw = fs::read_to_string(&envelope_path).map_err(|e| {
            format!(
                "FAIL_CLOSED: falha ao ler AgiProtocolDispatchEnvelope em {}: {e}",
                envelope_path.display()
            )
        })?;
        let agi_protocol_envelope: AgiProtocolDispatchEnvelope =
            serde_json::from_str(&envelope_raw).map_err(|e| {
                format!(
                    "FAIL_CLOSED: JSON inválido para AgiProtocolDispatchEnvelope em {}: {e}",
                    envelope_path.display()
                )
            })?;

        let telemetry = match telemetry_path {
            Some(path) => {
                let raw = fs::read_to_string(&path).map_err(|e| {
                    format!(
                        "FAIL_CLOSED: falha ao ler TelemetryInput em {}: {e}",
                        path.display()
                    )
                })?;
                let parsed: TelemetryInput = serde_json::from_str(&raw).map_err(|e| {
                    format!(
                        "FAIL_CLOSED: JSON inválido para TelemetryInput em {}: {e}",
                        path.display()
                    )
                })?;
                Some(parsed)
            }
            None => None,
        };

        Ok(Self {
            tau_epistemic_label,
            adapter_manifest_id,
            agi_protocol_envelope,
            telemetry,
        })
    }
}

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

    /// Submete uma ação protegida tipada ao endpoint canônico `/v1/work` usando
    /// exclusivamente `ProposedWork::try_from_protected_prompt` (fail-closed).
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_protected_action(
        &self,
        capability: &str,
        action_summary: &str,
        trust_anchor: Option<&str>,
        tau_epistemic_label: TauEpistemicLabel,
        adapter_manifest_id: &str,
        agi_protocol_envelope: AgiProtocolDispatchEnvelope,
        telemetry: Option<TelemetryInput>,
    ) -> Result<WorkExecutionResponse, RuntimeClientError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let work = ProposedWork::try_from_protected_prompt(
            self.actor.clone(),
            action_summary,
            capability,
            trust_anchor,
            now,
            tau_epistemic_label,
            adapter_manifest_id,
            agi_protocol_envelope,
            telemetry,
        )?;
        self.client.submit_work(&work).await
    }
}
