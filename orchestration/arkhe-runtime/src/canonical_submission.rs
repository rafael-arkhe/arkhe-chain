//! Submissão canônica de ações protegidas dos binários auxiliares (`arkhe-capability-broker`,
//! `arkhe-solana-swap-gateway`, `arkhe-ap2-role`) ao pipeline governado do `arkhe-runtime`
//! por meio da crate compartilhada `arkhe-runtime-client`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_runtime_client::{
    validate_adapter_manifest_id, AgiProtocolDispatchEnvelope, AgiProtocolVerifier,
    ArkheRuntimeClient, ProposedWork, RuntimeClientError, StatefulAgiProtocolVerifier,
    TauEpistemicLabel, TelemetryInput, WorkExecutionResponse,
};

/// Submissão tipada e fail-closed de uma ação protegida ao pipeline canônico `POST /v1/work`.
///
/// Exige explicitamente rótulo epistêmico `τ` não auto-autorizante, identificador lexical P9
/// (`adapter_manifest_id`) e envelope canônico `AgiProtocolDispatchEnvelope` (`P8 -> P7-HLC -> P6`),
/// proibindo a fabricação sintética de telemetria quando `telemetry` for `None`.
#[derive(Debug, Clone)]
pub struct ProtectedActionSubmission {
    pub capability: String,
    pub action_summary: String,
    pub trust_anchor: Option<String>,
    pub tau_epistemic_label: TauEpistemicLabel,
    pub adapter_manifest_id: String,
    pub agi_protocol_envelope: AgiProtocolDispatchEnvelope,
    pub telemetry: Option<TelemetryInput>,
}

impl ProtectedActionSubmission {
    /// Carrega e valida os campos obrigatórios de uma ação protegida a partir de flags CLI
    /// com fallback para `ARKHE_TAU_LABEL`, `ARKHE_ADAPTER_MANIFEST_ID` e
    /// `ARKHE_AGI_PROTOCOL_ENVELOPE_FILE`. Falha fechado se qualquer campo obrigatório estiver
    /// ausente ou inválido.
    pub fn from_cli_or_env(
        capability: impl Into<String>,
        action_summary: impl Into<String>,
        trust_anchor: Option<String>,
        tau_label: Option<String>,
        adapter_manifest_id: Option<String>,
        agi_protocol_envelope_file: Option<PathBuf>,
        telemetry: Option<TelemetryInput>,
    ) -> Result<Self, String> {
        let tau_raw = tau_label
            .or_else(|| std::env::var("ARKHE_TAU_LABEL").ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "FAIL_CLOSED: --tau-label ou ARKHE_TAU_LABEL é obrigatório para submissões protegidas"
                    .to_string()
            })?;
        let tau_epistemic_label: TauEpistemicLabel =
            serde_json::from_value(serde_json::Value::String(tau_raw.clone())).map_err(|_| {
                format!(
                    "FAIL_CLOSED: --tau-label inválido `{tau_raw}` (permitidos apenas rótulos não auto-autorizantes: {})",
                    TauEpistemicLabel::ALLOWED_SUBMISSION_LABELS.join(", ")
                )
            })?;

        let manifest_id = adapter_manifest_id
            .or_else(|| std::env::var("ARKHE_ADAPTER_MANIFEST_ID").ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "FAIL_CLOSED: --adapter-manifest-id ou ARKHE_ADAPTER_MANIFEST_ID é obrigatório para submissões protegidas"
                    .to_string()
            })?;
        validate_adapter_manifest_id(&manifest_id)
            .map_err(|err| format!("FAIL_CLOSED: --adapter-manifest-id inválido: {err}"))?;

        let envelope_path = agi_protocol_envelope_file
            .or_else(|| {
                std::env::var("ARKHE_AGI_PROTOCOL_ENVELOPE_FILE")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .ok_or_else(|| {
                "FAIL_CLOSED: --agi-protocol-envelope-file ou ARKHE_AGI_PROTOCOL_ENVELOPE_FILE é obrigatório para submissões protegidas"
                    .to_string()
            })?;
        let envelope_raw = fs::read_to_string(&envelope_path).map_err(|err| {
            format!(
                "FAIL_CLOSED: falha ao ler --agi-protocol-envelope-file `{}`: {err}",
                envelope_path.display()
            )
        })?;
        let agi_protocol_envelope: AgiProtocolDispatchEnvelope =
            serde_json::from_str(&envelope_raw).map_err(|err| {
                format!(
                    "FAIL_CLOSED: JSON inválido em --agi-protocol-envelope-file `{}`: {err}",
                    envelope_path.display()
                )
            })?;

        Ok(Self {
            capability: capability.into(),
            action_summary: action_summary.into(),
            trust_anchor,
            tau_epistemic_label,
            adapter_manifest_id: manifest_id,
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

    /// Submete uma ação protegida tipada ao endpoint canônico `/v1/work`, validando
    /// `adapter_manifest_id` e a cadeia `AgiProtocolDispatchEnvelope` (`P8 -> P7-HLC -> P6`)
    /// em modo fail-closed antes do envio HTTP e preservando `telemetry` sem fabricação sintética.
    pub async fn submit_protected_action(
        &self,
        submission: &ProtectedActionSubmission,
    ) -> Result<WorkExecutionResponse, RuntimeClientError> {
        validate_adapter_manifest_id(&submission.adapter_manifest_id)?;
        let now_duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let observed_physical_ms = now_duration.as_millis() as u64;
        StatefulAgiProtocolVerifier::new()
            .verify_chain(&submission.agi_protocol_envelope, observed_physical_ms)
            .map_err(|err| {
                RuntimeClientError::Unauthorized(format!(
                    "FAIL_CLOSED [{}]: {err}",
                    err.code().as_str()
                ))
            })?;

        let now = now_duration.as_secs() as i64;
        let mut work = ProposedWork::from_prompt(
            self.actor.clone(),
            &submission.action_summary,
            &submission.capability,
            submission.trust_anchor.as_deref(),
            now,
        )
        .with_tau_epistemic_label(submission.tau_epistemic_label)
        .with_adapter_manifest_id(submission.adapter_manifest_id.clone())?
        .with_agi_protocol_envelope(submission.agi_protocol_envelope.clone());
        work.telemetry = submission.telemetry.clone();
        self.client.submit_work(&work).await
    }
}
