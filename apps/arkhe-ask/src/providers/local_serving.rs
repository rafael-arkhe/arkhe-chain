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
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const MAX_STREAM_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_LOCAL_PROMPT_BYTES: usize = 32 * 1024;
const DEFAULT_VLLM_CONTEXT_TOKENS: u32 = 8_192;

const GROUNDED_SYSTEM_PROMPT: &str = "Answer ONLY with a JSON object \
    {\"answer\": string, \"claims\": [{\"text\": string, \"evidence_id\": string}]}. \
    Every claim must cite one of the provided chunk ids. Use only facts present in the context.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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
        "additionalProperties": false,
        "required": ["answer", "claims"],
        "properties": {
            "answer": { "type": "string" },
            "claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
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
        arkhe_rag::from_strict_json_str(json_slice).map_err(|e| format!("answer json: {e}"))?;
    if parsed.claims.is_empty() {
        return Err("modelo retornou resposta sem claims; recusando saída não verificável".into());
    }
    Ok(GeneratedAnswer {
        answer: parsed.answer,
        claims: parsed.claims,
    })
}

fn apply_w3c_headers(mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    for (name, value) in arkhe_telemetry::current_w3c_headers() {
        req = req.header(name, value);
    }
    req
}

fn current_w3c_extra_headers() -> Vec<(String, String)> {
    arkhe_telemetry::current_w3c_headers()
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect()
}

fn is_explicit_loopback_endpoint(base_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(base_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return true;
    }
    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    ip_candidate
        .parse::<std::net::IpAddr>()
        .is_ok_and(arkhe_core::egress::is_loopback_ip)
}

fn build_streaming_http_client(
    timeout_seconds: u64,
    allow_loopback: bool,
) -> Result<reqwest::Client, String> {
    arkhe_core::egress::build_hardened_http_client(
        Duration::from_secs(timeout_seconds),
        Duration::from_secs(5),
        allow_loopback,
    )
    .map_err(|_| "falha ao inicializar cliente HTTP de streaming".to_string())
}

fn validate_streaming_endpoint(raw_url: &str) -> Result<reqwest::Url, String> {
    let allow_loopback = is_explicit_loopback_endpoint(raw_url);
    arkhe_core::egress::validate_rpc_or_http_endpoint(raw_url, allow_loopback)
        .map_err(|e| format!("endpoint de streaming bloqueado por política de egresso: {e}"))
}

/// Valida `finish_reason` OpenAI-compatible em modo fail-closed.
///
/// Rejeita `"content_filter"`, `"length"` (truncamento por `max_tokens`) e qualquer
/// valor presente diferente de `"stop"`.
pub(crate) fn validate_openai_finish_reason(
    provider: &str,
    finish_reason: Option<&str>,
) -> Result<(), String> {
    match finish_reason {
        None | Some("stop") => Ok(()),
        Some("content_filter") => Err(format!(
            "{provider}: resposta bloqueada por filtro de conteúdo"
        )),
        Some("length") => Err(format!(
            "{provider}: geração truncada por limite de tokens (finish_reason=length)"
        )),
        Some(other) => Err(format!(
            "{provider}: finish_reason não permitido em inferência grounded: {other}"
        )),
    }
}

/// Rejeita `tool_calls` não vazios ou malformados em respostas grounded (`O(1)`).
pub(crate) fn validate_no_tool_calls(
    provider: &str,
    tool_calls: Option<&Value>,
) -> Result<(), String> {
    if tool_calls.is_some_and(|t| t.as_array().is_none_or(|a| !a.is_empty())) {
        return Err(format!(
            "{provider}: tool_calls não permitidos em inferência grounded"
        ));
    }
    Ok(())
}

/// Estima tokens de entrada de forma conservadora em `O(n)` tempo e `O(1)` espaço.
fn estimate_prompt_tokens(system: &str, user: &str) -> u32 {
    let char_count = system.chars().count().saturating_add(user.chars().count());
    let word_count = system
        .split_whitespace()
        .count()
        .saturating_add(user.split_whitespace().count());
    let estimated = char_count.div_ceil(4).max(word_count);
    u32::try_from(estimated).unwrap_or(u32::MAX)
}

/// Valida o orçamento Stage 3 KV (bytes e tokens de contexto) antes do envio HTTP.
pub(crate) fn validate_prompt_budget(
    provider: &str,
    system: &str,
    user: &str,
    max_output_tokens: u32,
    max_context_tokens: u32,
) -> Result<(), String> {
    if system.len().saturating_add(user.len()) > MAX_LOCAL_PROMPT_BYTES {
        return Err(format!("{provider}: prompt excede limite de 32 KiB"));
    }
    if max_output_tokens >= max_context_tokens {
        return Err(format!(
            "{provider}: max_output_tokens ({max_output_tokens}) deve ser menor que max_context_tokens ({max_context_tokens})"
        ));
    }
    let estimated_input_tokens = estimate_prompt_tokens(system, user);
    if estimated_input_tokens.saturating_add(max_output_tokens) > max_context_tokens {
        return Err(format!(
            "{provider}: orçamento de contexto KV excedido (entrada estimada {estimated_input_tokens} + max_tokens {max_output_tokens} > max_context_tokens {max_context_tokens})"
        ));
    }
    Ok(())
}

fn parse_openai_non_streaming_content(payload: &Value) -> Result<String, String> {
    let choice = payload
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| "vllm: resposta sem choices".to_string())?;
    validate_openai_finish_reason("vllm", choice.get("finish_reason").and_then(Value::as_str))?;
    let message = choice
        .get("message")
        .ok_or_else(|| "vllm: choice sem objeto message".to_string())?;
    validate_no_tool_calls("vllm", message.get("tool_calls"))?;
    let content = message
        .get("content")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "vllm: message.content ausente ou vazio".to_string())?;
    Ok(content.to_string())
}

/// Provedor [`LlmProvider`] apoiado em [`OllamaClient`] com validação fail-closed
/// de `model_digest` antes e depois da inferência.
pub struct OllamaLlmProvider {
    client: OllamaClient,
    stream_client: reqwest::Client,
}

impl OllamaLlmProvider {
    /// Constrói o adapter Ollama a partir de [`OllamaConfig`].
    pub fn new(config: OllamaConfig) -> Result<Self, String> {
        let timeout_seconds = config.timeout_seconds;
        let allow_loopback = is_explicit_loopback_endpoint(&config.base_url);
        arkhe_core::egress::validate_rpc_or_http_endpoint(&config.base_url, allow_loopback)
            .map_err(|e| format!("ollama endpoint bloqueado por SSRF: {e}"))?;
        let client = OllamaClient::new(config).map_err(|e| format!("ollama config: {e}"))?;
        let stream_client = build_streaming_http_client(timeout_seconds, allow_loopback)?;
        Ok(Self {
            client,
            stream_client,
        })
    }

    /// Constrói o adapter envolvendo um [`OllamaClient`] já inicializado com cliente
    /// HTTP de streaming endurecido (fail-closed, sem fallback silencioso).
    pub fn try_from_client(client: OllamaClient) -> Result<Self, String> {
        let allow_loopback = is_explicit_loopback_endpoint(&client.config().base_url);
        arkhe_core::egress::validate_rpc_or_http_endpoint(
            &client.config().base_url,
            allow_loopback,
        )
        .map_err(|e| format!("ollama endpoint bloqueado por SSRF: {e}"))?;
        let stream_client =
            build_streaming_http_client(client.config().timeout_seconds, allow_loopback)?;
        Ok(Self {
            client,
            stream_client,
        })
    }

    /// Constrói o adapter envolvendo um [`OllamaClient`] já inicializado com cliente
    /// HTTP de streaming endurecido (fail-closed, sem fallback silencioso).
    pub fn from_client(client: OllamaClient) -> Result<Self, String> {
        Self::try_from_client(client)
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
        let extra_headers = current_w3c_extra_headers();
        let completion = self
            .client
            .chat_with_headers(
                GROUNDED_SYSTEM_PROMPT,
                &user,
                Some(grounded_answer_json_schema()),
                &extra_headers,
            )
            .await
            .map_err(|e| format!("ollama: {e}"))?;
        parse_grounded_answer(&completion.content)
    }

    async fn stream_answer(
        &self,
        query: &str,
        chunks: &[StoredChunk],
        delta_tx: mpsc::Sender<String>,
    ) -> Result<GeneratedAnswer, String> {
        let user = format_grounded_user_prompt(query, chunks);
        if GROUNDED_SYSTEM_PROMPT.len() + user.len() > 32 * 1024 {
            return Err("ollama: prompt excede 32 KiB".into());
        }
        self.client
            .validate_model()
            .await
            .map_err(|e| format!("ollama: {e}"))?;

        let cfg = self.client.config();
        let url = format!("{}/api/chat", cfg.base_url.trim_end_matches('/'));
        let validated_url = validate_streaming_endpoint(&url)?;
        let request = json!({
            "model": cfg.model,
            "stream": true,
            "think": false,
            "keep_alive": "5m",
            "messages": [
                { "role": "system", "content": GROUNDED_SYSTEM_PROMPT },
                { "role": "user", "content": user }
            ],
            "format": grounded_answer_json_schema(),
            "options": {
                "temperature": 0,
                "num_ctx": cfg.context_tokens,
                "num_predict": cfg.max_output_tokens
            }
        });

        let mut response = apply_w3c_headers(self.stream_client.post(validated_url).json(&request))
            .send()
            .await
            .map_err(|_| "ollama: indisponível ou timeout durante streaming".to_string())?;
        if !response.status().is_success() {
            return Err(format!("ollama: HTTP {}", response.status().as_u16()));
        }

        let mut line_buf = Vec::new();
        let mut total_bytes: usize = 0;
        let mut accumulated = String::new();
        let mut completed = false;

        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "ollama: falha ao ler stream NDJSON".to_string())?
        {
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > MAX_STREAM_RESPONSE_BYTES {
                return Err("ollama: stream excede limite de 1 MiB".into());
            }
            line_buf.extend_from_slice(&chunk);

            while let Some(newline_pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = line_buf.drain(..=newline_pos).collect();
                let line = std::str::from_utf8(&raw_line)
                    .map_err(|_| "ollama: linha NDJSON UTF-8 inválida".to_string())?
                    .trim();
                if line.is_empty() {
                    continue;
                }
                let done =
                    process_ollama_ndjson_line(line, &cfg.model, &mut accumulated, &delta_tx)
                        .await?;
                if done {
                    completed = true;
                    break;
                }
            }
            if completed {
                break;
            }
        }

        if !completed && !line_buf.is_empty() {
            let tail = std::str::from_utf8(&line_buf)
                .map_err(|_| "ollama: cauda NDJSON UTF-8 inválida".to_string())?
                .trim();
            if !tail.is_empty() {
                completed =
                    process_ollama_ndjson_line(tail, &cfg.model, &mut accumulated, &delta_tx)
                        .await?;
            }
        }

        if !completed {
            return Err("ollama: stream encerrado antes de done=true".into());
        }

        self.client
            .validate_model()
            .await
            .map_err(|e| format!("ollama: {e}"))?;
        parse_grounded_answer(&accumulated)
    }
}

async fn process_ollama_ndjson_line(
    line: &str,
    expected_model: &str,
    accumulated: &mut String,
    delta_tx: &mpsc::Sender<String>,
) -> Result<bool, String> {
    let value: Value = arkhe_rag::from_strict_json_str(line)
        .map_err(|e| format!("ollama: JSON NDJSON inválido: {e}"))?;
    if value.get("error").is_some() {
        return Err("ollama: provedor retornou erro no stream".into());
    }
    if value.get("model").and_then(Value::as_str) != Some(expected_model) {
        return Err("ollama: modelo divergente no frame NDJSON".into());
    }
    let done = value.get("done").and_then(Value::as_bool).unwrap_or(false);
    if done
        && value
            .get("done_reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r != "stop")
    {
        return Err("ollama: geração truncada ou interrompida".into());
    }
    if let Some(message) = value.get("message") {
        if message.get("role").and_then(Value::as_str) != Some("assistant")
            || message
                .get("tool_calls")
                .is_some_and(|t| t.as_array().is_none_or(|a| !a.is_empty()))
        {
            return Err("ollama: role ou tool_calls inesperados no stream".into());
        }
        if let Some(piece) = message.get("content").and_then(Value::as_str) {
            if !piece.is_empty() {
                accumulated.push_str(piece);
                if !done && delta_tx.send(piece.to_string()).await.is_err() {
                    return Err("ollama: cliente desconectou durante stream".into());
                }
            }
        }
    }
    Ok(done)
}

/// Provedor [`LlmProvider`] compatível com vLLM/OpenAI apoiado diretamente em
/// [`OpenAiCompatibleAdapter`] de `integration/arkhe-ollama`.
pub struct VllmOpenAiCompatibleProvider<T: HttpTransport = ReqwestHttpTransport> {
    adapter: OpenAiCompatibleAdapter<T>,
    stream_client: Option<reqwest::Client>,
}

impl VllmOpenAiCompatibleProvider<ReqwestHttpTransport> {
    /// Constrói o adapter vLLM/OpenAI-compatible usando transporte `reqwest` fail-closed.
    pub fn new(config: RemoteProviderConfig) -> Result<Self, String> {
        let timeout_seconds = config.timeout_seconds;
        let allow_loopback = is_explicit_loopback_endpoint(&config.base_url);
        arkhe_core::egress::validate_rpc_or_http_endpoint(&config.base_url, allow_loopback)
            .map_err(|e| format!("vllm endpoint bloqueado por SSRF: {e}"))?;
        let adapter =
            OpenAiCompatibleAdapter::new(config).map_err(|e| format!("vllm adapter: {e}"))?;
        let stream_client = build_streaming_http_client(timeout_seconds, allow_loopback)?;
        Ok(Self {
            adapter,
            stream_client: Some(stream_client),
        })
    }
}

impl<T: HttpTransport> VllmOpenAiCompatibleProvider<T> {
    /// Constrói o adapter envolvendo um [`OpenAiCompatibleAdapter`] (incluindo transporte injetável).
    pub fn from_adapter(adapter: OpenAiCompatibleAdapter<T>) -> Self {
        Self {
            adapter,
            stream_client: None,
        }
    }

    /// Retorna referência ao [`OpenAiCompatibleAdapter`] subjacente.
    pub fn adapter(&self) -> &OpenAiCompatibleAdapter<T> {
        &self.adapter
    }
}

#[async_trait]
impl<T: HttpTransport> LlmProvider for VllmOpenAiCompatibleProvider<T> {
    async fn answer(&self, query: &str, chunks: &[StoredChunk]) -> Result<GeneratedAnswer, String> {
        let cfg = self.adapter.config();
        let user = format_grounded_user_prompt(query, chunks);
        let max_tokens = cfg.default_max_output_tokens.clamp(1, 65_536);
        let max_context_tokens = cfg
            .max_context_tokens
            .unwrap_or(DEFAULT_VLLM_CONTEXT_TOKENS);
        validate_prompt_budget(
            "vllm",
            GROUNDED_SYSTEM_PROMPT,
            &user,
            max_tokens,
            max_context_tokens,
        )?;
        let extra_headers = current_w3c_extra_headers();
        let content = self
            .adapter
            .chat_completion_with_headers(
                Some(GROUNDED_SYSTEM_PROMPT),
                &user,
                None,
                Some(json!({ "type": "json_object" })),
                &extra_headers,
            )
            .await
            .map_err(|e| format!("vllm: {e}"))?;
        parse_grounded_answer(&content)
    }

    async fn stream_answer(
        &self,
        query: &str,
        chunks: &[StoredChunk],
        delta_tx: mpsc::Sender<String>,
    ) -> Result<GeneratedAnswer, String> {
        let Some(ref client) = self.stream_client else {
            return self.answer(query, chunks).await;
        };

        let cfg = self.adapter.config();
        let user = format_grounded_user_prompt(query, chunks);
        let max_tokens = cfg.default_max_output_tokens.clamp(1, 65_536);
        let max_context_tokens = cfg
            .max_context_tokens
            .unwrap_or(DEFAULT_VLLM_CONTEXT_TOKENS);
        validate_prompt_budget(
            "vllm",
            GROUNDED_SYSTEM_PROMPT,
            &user,
            max_tokens,
            max_context_tokens,
        )?;
        let body = json!({
            "model": cfg.model_id,
            "messages": [
                { "role": "system", "content": GROUNDED_SYSTEM_PROMPT },
                { "role": "user", "content": user }
            ],
            "temperature": 0,
            "max_tokens": max_tokens,
            "stream": true,
            "response_format": { "type": "json_object" }
        });

        let endpoint = cfg.endpoint_url("chat/completions");
        let validated_url = validate_streaming_endpoint(&endpoint)?;
        let mut req_builder = client
            .post(validated_url)
            .header("Authorization", format!("Bearer {}", cfg.api_key.expose()))
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream, application/json");
        for (name, value) in &cfg.extra_headers {
            req_builder = req_builder.header(name.as_str(), value.as_str());
        }
        req_builder = apply_w3c_headers(req_builder);

        let mut response = req_builder.json(&body).send().await.map_err(|err| {
            let sanitized = cfg.api_key.redact_in(&err.to_string());
            format!("vllm: falha ao iniciar stream SSE: {sanitized}")
        })?;
        if !response.status().is_success() {
            return Err(format!("vllm: HTTP {}", response.status().as_u16()));
        }

        let is_sse = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

        if !is_sse {
            let mut raw = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| "vllm: falha ao ler resposta HTTP".to_string())?
            {
                if raw.len().saturating_add(chunk.len()) > MAX_STREAM_RESPONSE_BYTES {
                    return Err("vllm: resposta excede limite de 1 MiB".into());
                }
                raw.extend_from_slice(&chunk);
            }
            let payload: Value = arkhe_rag::from_strict_json_slice(&raw)
                .map_err(|e| format!("vllm: JSON de resposta inválido: {e}"))?;
            let content = parse_openai_non_streaming_content(&payload)?;
            return parse_grounded_answer(&content);
        }

        let mut line_buf = Vec::new();
        let mut total_bytes: usize = 0;
        let mut accumulated = String::new();
        let mut saw_done = false;

        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "vllm: falha ao ler frame SSE upstream".to_string())?
        {
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > MAX_STREAM_RESPONSE_BYTES {
                return Err("vllm: stream SSE excede limite de 1 MiB".into());
            }
            line_buf.extend_from_slice(&chunk);

            while let Some(newline_pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = line_buf.drain(..=newline_pos).collect();
                let line = std::str::from_utf8(&raw_line)
                    .map_err(|_| "vllm: linha SSE UTF-8 inválida".to_string())?
                    .trim_end_matches(['\r', '\n']);
                if process_vllm_sse_line(line, &mut accumulated, &delta_tx).await? {
                    saw_done = true;
                    break;
                }
            }
            if saw_done {
                break;
            }
        }

        if !saw_done && !line_buf.is_empty() {
            let tail = std::str::from_utf8(&line_buf)
                .map_err(|_| "vllm: cauda SSE UTF-8 inválida".to_string())?
                .trim_end_matches(['\r', '\n']);
            let _ = process_vllm_sse_line(tail, &mut accumulated, &delta_tx).await?;
        }

        if accumulated.trim().is_empty() {
            return Err("vllm: stream SSE encerrado sem conteúdo textual".into());
        }
        parse_grounded_answer(&accumulated)
    }
}

async fn process_vllm_sse_line(
    line: &str,
    accumulated: &mut String,
    delta_tx: &mpsc::Sender<String>,
) -> Result<bool, String> {
    let Some(raw_data) = line.strip_prefix("data:") else {
        return Ok(false);
    };
    let payload = raw_data.trim();
    if payload.is_empty() {
        return Ok(false);
    }
    if payload == "[DONE]" {
        return Ok(true);
    }
    let frame: Value = arkhe_rag::from_strict_json_str(payload)
        .map_err(|e| format!("vllm: frame SSE JSON inválido: {e}"))?;
    let Some(choice) = frame
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
    else {
        return Ok(false);
    };
    validate_openai_finish_reason("vllm", choice.get("finish_reason").and_then(Value::as_str))?;
    if let Some(delta) = choice.get("delta") {
        validate_no_tool_calls("vllm", delta.get("tool_calls"))?;
        if let Some(piece) = delta.get("content").and_then(Value::as_str) {
            if !piece.is_empty() {
                accumulated.push_str(piece);
                if delta_tx.send(piece.to_string()).await.is_err() {
                    return Err("vllm: cliente desconectou durante stream SSE".into());
                }
            }
        }
    }
    Ok(false)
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
            max_context_tokens,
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
            .and_then(|c| c.with_max_context_tokens(max_context_tokens))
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn ollama_from_client_returns_ok_with_hardened_streaming_client() {
        let cfg = OllamaConfig {
            base_url: "http://127.0.0.1:11434".into(),
            model: "qwen2.5:7b".into(),
            model_digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            timeout_seconds: 15,
            context_tokens: 4096,
            max_output_tokens: 512,
        };
        let client = OllamaClient::new(cfg).expect("OllamaClient válido deve inicializar");
        let provider = OllamaLlmProvider::from_client(client)
            .expect("from_client deve inicializar cliente HTTP endurecido sem fallback");
        assert_eq!(provider.client().config().model, "qwen2.5:7b");
    }

    #[tokio::test]
    async fn streaming_http_client_does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });

        let client = build_streaming_http_client(5, true).expect("cliente de streaming endurecido");
        let resp = client
            .get(format!("http://{addr}/api/chat"))
            .send()
            .await
            .expect("resposta 302 deve retornar sem seguir redirecionamento");
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        server.abort();

        for blocked_url in [
            "http://10.0.0.1/v1/chat/completions",
            "https://10.0.0.1/v1/chat/completions",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
        ] {
            assert!(
                validate_streaming_endpoint(blocked_url).is_err(),
                "validate_streaming_endpoint deve rejeitar IP privado/metadata: {blocked_url}"
            );
        }

        let err = client
            .get("http://metadata.google.internal/computeMetadata/v1/")
            .send()
            .await
            .expect_err(
                "cliente de streaming deve bloquear host de metadata via SafeEgressResolver",
            );
        assert!(
            format!("{err:?}").contains("bloqueado na resolução DNS"),
            "bloqueio de metadata deve partir de SafeEgressResolver (err={err:?})"
        );
    }

    #[tokio::test]
    async fn streaming_http_client_blocks_private_and_metadata_egress() {
        for forbidden in [
            "https://10.0.0.1",
            "https://100.64.0.1",
            "https://[fc00::1]",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal",
        ] {
            let ollama_cfg = OllamaConfig {
                base_url: forbidden.to_string(),
                model: "qwen2.5:7b".into(),
                model_digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .into(),
                timeout_seconds: 5,
                context_tokens: 4096,
                max_output_tokens: 512,
            };
            assert!(
                OllamaLlmProvider::new(ollama_cfg).is_err(),
                "OllamaLlmProvider::new deve rejeitar destino privado/metadata: {forbidden}"
            );
        }

        // SafeEgressResolver em modo estrito (allow_loopback = false) bloqueia localhost e metadata.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let strict_client = build_streaming_http_client(2, false).expect("cliente estrito");
        assert!(
            strict_client
                .get(format!("http://localhost:{}/v1/chat/completions", addr.port()))
                .send()
                .await
                .is_err(),
            "build_streaming_http_client(allow_loopback=false) deve bloquear localhost via SafeEgressResolver"
        );
        assert!(
            strict_client
                .get("http://metadata.google.internal/computeMetadata/v1/")
                .send()
                .await
                .is_err(),
            "build_streaming_http_client deve bloquear metadata.google.internal via SafeEgressResolver"
        );

        let resolver = arkhe_core::egress::SafeEgressResolver::new(true);
        assert!(
            resolver
                .validate_addrs(vec!["10.0.0.1:443".parse().unwrap()])
                .is_err(),
            "SafeEgressResolver deve falhar fechado em IP RFC1918"
        );
        assert!(
            resolver
                .validate_addrs(vec!["100.64.0.1:443".parse().unwrap()])
                .is_err(),
            "SafeEgressResolver deve falhar fechado em IP CGNAT"
        );
        assert!(
            resolver
                .validate_addrs(vec!["[fc00::1]:443".parse().unwrap()])
                .is_err(),
            "SafeEgressResolver deve falhar fechado em IPv6 ULA"
        );
        assert!(
            resolver
                .validate_addrs(vec!["[fd00:ec2::254]:80".parse().unwrap()])
                .is_err(),
            "SafeEgressResolver deve falhar fechado em IMDS IPv6"
        );
    }
}
