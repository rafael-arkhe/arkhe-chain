//! Adapters de model serving local e OpenAI-compatible para `arkhe-ask`.
//!
//! Reutiliza integralmente `integration/arkhe-ollama` (`OllamaClient` com pin de
//! `model_digest` e `OpenAiCompatibleAdapter` compatível com vLLM/OpenAI), sem
//! duplicar cliente HTTP.

use crate::pipeline::{Embedder, GeneratedAnswer, LlmProvider, ServingBackendConfig, StoredChunk};
use crate::providers::azure::AzureOpenAiProvider;
use crate::providers::EchoProvider;
use arkhe_ollama::providers::{
    HttpTransport, OpenAiCompatibleAdapter, RemoteProviderConfig, RemoteProviderKind,
    ReqwestHttpTransport, SecretKey,
};
use arkhe_ollama::{Config as OllamaConfig, OllamaClient};
use arkhe_rag::ncm_harness::ClaimData;
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const GROUNDED_SYSTEM_PROMPT: &str = "Answer ONLY with a JSON object \
    {\"answer\": string, \"claims\": [{\"text\": string, \"evidence_id\": string}]}. \
    Every claim must cite one of the provided chunk ids. Use only facts present in the context.";

#[derive(Deserialize)]
struct AnswerJson {
    answer: String,
    claims: Vec<ClaimData>,
}

fn format_grounded_user_prompt(query: &str, chunks: &[StoredChunk]) -> String {
    let context = chunks
        .iter()
        .map(|c| format!("[{}] {}", c.id, c.text))
        .collect::<Vec<_>>()
        .join("\n");
    format!("Context:\n{context}\n\nQuestion: {query}")
}

fn grounded_answer_json_schema() -> serde_json::Value {
    json!({
        "type": "object",
        "required": ["answer", "claims"],
        "properties": {
            "answer": { "type": "string" },
            "claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["text", "evidence_id"],
                    "properties": {
                        "text": { "type": "string" },
                        "evidence_id": { "type": "string" }
                    }
                }
            }
        }
    })
}

fn strip_optional_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest
            .strip_prefix("json")
            .or_else(|| rest.strip_prefix("JSON"))
            .unwrap_or(rest);
        let after_newline = after_lang
            .strip_prefix("\r\n")
            .or_else(|| after_lang.strip_prefix('\n'))
            .unwrap_or(after_lang);
        if let Some(inner) = after_newline.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

fn parse_grounded_answer(raw: &str) -> Result<GeneratedAnswer, String> {
    let json_slice = strip_optional_json_fence(raw);
    let parsed: AnswerJson =
        serde_json::from_str(json_slice).map_err(|e| format!("answer json: {e}"))?;
    if parsed.claims.is_empty() {
        return Err("modelo retornou resposta sem claims; recusando saída não verificável".into());
    }
    Ok(GeneratedAnswer {
        answer: parsed.answer,
        claims: parsed.claims,
    })
}

/// Provedor [`LlmProvider`] apoiado em [`OllamaClient`] com validação fail-closed
/// de `model_digest` antes e depois da inferência.
pub struct OllamaLlmProvider {
    client: OllamaClient,
}

impl OllamaLlmProvider {
    /// Constrói o adapter Ollama a partir de [`OllamaConfig`].
    pub fn new(config: OllamaConfig) -> Result<Self, String> {
        let client = OllamaClient::new(config).map_err(|e| format!("ollama config: {e}"))?;
        Ok(Self { client })
    }

    /// Constrói o adapter envolvendo um [`OllamaClient`] já inicializado.
    pub fn from_client(client: OllamaClient) -> Self {
        Self { client }
    }

    /// Retorna referência ao cliente `arkhe-ollama` subjacente.
    pub fn client(&self) -> &OllamaClient {
        &self.client
    }
}

#[async_trait]
impl LlmProvider for OllamaLlmProvider {
    async fn answer(&self, query: &str, chunks: &[StoredChunk]) -> Result<GeneratedAnswer, String> {
        let user = format_grounded_user_prompt(query, chunks);
        let completion = self
            .client
            .chat(
                GROUNDED_SYSTEM_PROMPT,
                &user,
                Some(grounded_answer_json_schema()),
            )
            .await
            .map_err(|e| format!("ollama: {e}"))?;
        parse_grounded_answer(&completion.content)
    }
}

/// Provedor [`LlmProvider`] compatível com vLLM/OpenAI apoiado diretamente em
/// [`OpenAiCompatibleAdapter`] de `integration/arkhe-ollama`.
pub struct VllmOpenAiCompatibleProvider<T: HttpTransport = ReqwestHttpTransport> {
    adapter: OpenAiCompatibleAdapter<T>,
}

impl VllmOpenAiCompatibleProvider<ReqwestHttpTransport> {
    /// Constrói o adapter vLLM/OpenAI-compatible usando transporte `reqwest` fail-closed.
    pub fn new(config: RemoteProviderConfig) -> Result<Self, String> {
        let adapter =
            OpenAiCompatibleAdapter::new(config).map_err(|e| format!("vllm adapter: {e}"))?;
        Ok(Self { adapter })
    }
}

impl<T: HttpTransport> VllmOpenAiCompatibleProvider<T> {
    /// Constrói o adapter envolvendo um [`OpenAiCompatibleAdapter`] (incluindo transporte injetável).
    pub fn from_adapter(adapter: OpenAiCompatibleAdapter<T>) -> Self {
        Self { adapter }
    }

    /// Retorna referência ao [`OpenAiCompatibleAdapter`] subjacente.
    pub fn adapter(&self) -> &OpenAiCompatibleAdapter<T> {
        &self.adapter
    }
}

#[async_trait]
impl<T: HttpTransport> LlmProvider for VllmOpenAiCompatibleProvider<T> {
    async fn answer(&self, query: &str, chunks: &[StoredChunk]) -> Result<GeneratedAnswer, String> {
        let user = format_grounded_user_prompt(query, chunks);
        let content = self
            .adapter
            .chat_completion(
                Some(GROUNDED_SYSTEM_PROMPT),
                &user,
                None,
                Some(json!({ "type": "json_object" })),
            )
            .await
            .map_err(|e| format!("vllm: {e}"))?;
        parse_grounded_answer(&content)
    }
}

/// Par selecionado de provedor LLM e embedder opcional.
pub type SelectedLlm = (Box<dyn LlmProvider>, Option<Arc<dyn Embedder>>);

/// Instancia o [`LlmProvider`] (e [`Embedder`] opcional) correspondente a [`ServingBackendConfig`].
pub fn select_llm_from_config(config: ServingBackendConfig) -> Result<SelectedLlm, String> {
    match config {
        ServingBackendConfig::Azure {
            endpoint,
            deployment,
            embedding_deployment,
            api_version,
            api_key,
        } => {
            let provider =
                AzureOpenAiProvider::new(&endpoint, &deployment, &api_version, &api_key)?
                    .with_embedding_deployment(&embedding_deployment);
            tracing::info!(provider = "azure-openai", "provedor LLM configurado");
            let embedder: Arc<dyn Embedder> = Arc::new(provider.clone());
            Ok((Box::new(provider), Some(embedder)))
        }
        ServingBackendConfig::Ollama {
            base_url,
            model,
            model_digest,
            timeout_seconds,
            context_tokens,
            max_output_tokens,
        } => {
            let provider = OllamaLlmProvider::new(OllamaConfig {
                base_url,
                model: model.clone(),
                model_digest,
                timeout_seconds,
                context_tokens,
                max_output_tokens,
            })?;
            tracing::info!(
                provider = "ollama",
                model = %model,
                "provedor LLM local Ollama configurado com pin de model_digest"
            );
            Ok((Box::new(provider), None))
        }
        ServingBackendConfig::VllmOpenAiCompatible {
            base_url,
            api_key,
            model_id,
            model_family,
            snapshot_id,
            timeout_seconds,
            max_output_tokens,
        } => {
            let secret = SecretKey::new(api_key).map_err(|e| format!("vllm api key: {e}"))?;
            let remote_cfg = RemoteProviderConfig::new(
                RemoteProviderKind::OpenAi,
                secret,
                model_id.clone(),
                snapshot_id,
            )
            .and_then(|c| c.with_base_url(base_url))
            .and_then(|c| c.with_model_family(model_family))
            .and_then(|c| c.with_timeout_seconds(timeout_seconds))
            .and_then(|c| c.with_default_max_output_tokens(max_output_tokens))
            .map_err(|e| format!("vllm config: {e}"))?;
            let provider = VllmOpenAiCompatibleProvider::new(remote_cfg)?;
            tracing::info!(
                provider = "vllm-openai-compatible",
                model = %model_id,
                "provedor LLM OpenAI-compatible (vLLM) configurado via arkhe-ollama"
            );
            Ok((Box::new(provider), None))
        }
    }
}

/// Seleciona o provedor LLM usando uma fonte de ambiente injetável, com fallback
/// explícito e registrado em log para [`EchoProvider`] quando não configurado.
pub fn select_llm_with_env<F>(get_var: F) -> (Box<dyn LlmProvider>, Option<Arc<dyn Embedder>>)
where
    F: Fn(&str) -> Option<String>,
{
    match ServingBackendConfig::from_env_with(get_var).and_then(select_llm_from_config) {
        Ok(selected) => selected,
        Err(reason) => {
            tracing::warn!(
                provider = "grounded-echo",
                %reason,
                "fallback explícito para provedor grounded-echo"
            );
            (Box::new(EchoProvider), None)
        }
    }
}

/// Seleciona o provedor LLM a partir das variáveis de ambiente do processo.
pub fn select_llm_from_env() -> (Box<dyn LlmProvider>, Option<Arc<dyn Embedder>>) {
    select_llm_with_env(|key| std::env::var(key).ok())
}
