//! Azure OpenAI provider — plain reqwest, no SDK.
//!
//! The Rust Azure OpenAI SDKs are early versions (`azure-openai-rs 0.1.0`);
//! the trait is the frontier, so the implementation talks HTTP directly and
//! stays replaceable. Conventions: `api-key` header (not Bearer), URL
//! `{endpoint}/openai/deployments/{deployment}/{path}?api-version={version}`.
//!
//! `answer` asks for a JSON object (`response_format: json_object`,
//! temperature 0) and refuses to return a `GeneratedAnswer` with zero
//! claims — an unverifiable answer is not returned.

use crate::pipeline::{GeneratedAnswer, LlmProvider, StoredChunk};
use arkhe_rag::ncm_harness::ClaimData;
use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Limite máximo de bytes aceito para respostas JSON do provedor Azure OpenAI.
pub const MAX_AZURE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Limite máximo de bytes aceito para o prompt enviado ao provedor Azure OpenAI (32 KiB).
pub const MAX_AZURE_PROMPT_BYTES: usize = 32 * 1024;

/// Orçamento padrão de janela de contexto (tokens) assumido para o provedor Azure OpenAI.
pub const DEFAULT_AZURE_CONTEXT_TOKENS: u32 = 8_192;

const AZURE_MAX_OUTPUT_TOKENS: u32 = 512;

#[derive(Clone)]
pub struct AzureOpenAiProvider {
    client: Client,
    endpoint: String,
    deployment: String,
    embedding_deployment: String,
    api_version: String,
    api_key: String,
    max_context_tokens: u32,
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    messages: Vec<Message<'a>>,
    temperature: f32,
    max_tokens: u32,
    response_format: ResponseFormat,
}

#[derive(Serialize)]
struct ResponseFormat {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'a str,
    content: String,
}

#[derive(Deserialize)]
struct ChatResponse {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ResponseMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct ResponseMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<serde_json::Value>,
}

/// Valida `finish_reason` do provedor Azure OpenAI em modo fail-closed.
///
/// Aceita apenas ausência (`None`) ou `"stop"`; rejeita `"length"`, `"content_filter"` e
/// qualquer outro valor presente.
fn validate_azure_finish_reason(finish_reason: Option<&str>) -> Result<(), String> {
    match finish_reason {
        None | Some("stop") => Ok(()),
        Some("content_filter") => Err("azure: resposta bloqueada por filtro de conteúdo".into()),
        Some("length") => {
            Err("azure: geração truncada por limite de tokens (finish_reason=length)".into())
        }
        Some(other) => Err(format!(
            "azure: finish_reason não permitido em inferência grounded: {other}"
        )),
    }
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

/// Valida teto de bytes (32 KiB) e orçamento de contexto KV antes do envio HTTP ao Azure OpenAI.
fn validate_azure_prompt_budget(
    system: &str,
    user: &str,
    max_output_tokens: u32,
    max_context_tokens: u32,
) -> Result<(), String> {
    if system.len().saturating_add(user.len()) > MAX_AZURE_PROMPT_BYTES {
        return Err("azure: prompt excede limite de 32 KiB".into());
    }
    if max_output_tokens >= max_context_tokens {
        return Err(format!(
            "azure: max_output_tokens ({max_output_tokens}) deve ser menor que max_context_tokens ({max_context_tokens})"
        ));
    }
    let estimated_input_tokens = estimate_prompt_tokens(system, user);
    if estimated_input_tokens.saturating_add(max_output_tokens) > max_context_tokens {
        return Err(format!(
            "azure: orçamento de contexto KV excedido (entrada estimada {estimated_input_tokens} + max_tokens {max_output_tokens} > max_context_tokens {max_context_tokens})"
        ));
    }
    Ok(())
}

#[derive(Serialize)]
struct EmbeddingRequest<'a> {
    input: &'a str,
    dimensions: u32,
}

#[derive(Deserialize)]
struct EmbeddingResponse {
    data: Vec<EmbeddingData>,
}

#[derive(Deserialize)]
struct EmbeddingData {
    embedding: Vec<f32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerJson {
    answer: String,
    claims: Vec<ClaimData>,
}

impl AzureOpenAiProvider {
    /// Test/tooling constructor with explicit configuration.
    pub fn new(
        endpoint: &str,
        deployment: &str,
        api_version: &str,
        api_key: &str,
    ) -> Result<Self, String> {
        Self::new_with_policy(endpoint, deployment, api_version, api_key, true)
    }

    /// Construtor com política explícita de egress (`SafeEgressResolver` + `Policy::none()`).
    pub fn new_with_policy(
        endpoint: &str,
        deployment: &str,
        api_version: &str,
        api_key: &str,
        allow_loopback: bool,
    ) -> Result<Self, String> {
        crate::validate_outbound_url(endpoint, allow_loopback)
            .map_err(|e| format!("AZURE_OPENAI_ENDPOINT rejected: {e}"))?;
        Ok(Self {
            client: crate::build_egress_client(Duration::from_secs(30), allow_loopback, None)
                .map_err(|e| format!("http client: {e}"))?,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            deployment: deployment.into(),
            embedding_deployment: deployment.into(),
            api_version: api_version.into(),
            api_key: api_key.into(),
            max_context_tokens: DEFAULT_AZURE_CONTEXT_TOKENS,
        })
    }

    /// From AZURE_OPENAI_ENDPOINT / _DEPLOYMENT / _API_VERSION (default
    /// 2024-10-21) / _API_KEY.
    pub fn from_env() -> Result<Self, String> {
        let missing = |var: &str| format!("{var} not set or empty");
        let required = |var: &str| {
            std::env::var(var)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| missing(var))
        };
        let endpoint = required("AZURE_OPENAI_ENDPOINT")?;
        let allow_loopback = crate::allow_loopback_upstreams_from_env();
        let deployment = required("AZURE_OPENAI_DEPLOYMENT")?;
        let api_key = required("AZURE_OPENAI_API_KEY")?;
        let api_version =
            std::env::var("AZURE_OPENAI_API_VERSION").unwrap_or_else(|_| "2024-10-21".into());
        let embedding_deployment = required("AZURE_OPENAI_EMBEDDING_DEPLOYMENT")?;
        Ok(Self::new_with_policy(
            &endpoint,
            &deployment,
            &api_version,
            &api_key,
            allow_loopback,
        )?
        .with_embedding_deployment(&embedding_deployment))
    }

    /// Select a separate embedding model deployment.
    pub fn with_embedding_deployment(mut self, deployment: &str) -> Self {
        self.embedding_deployment = deployment.into();
        self
    }

    /// Configura o teto de janela de contexto (em tokens) usado na validação de orçamento KV.
    pub fn with_max_context_tokens(mut self, max_context_tokens: u32) -> Self {
        self.max_context_tokens = max_context_tokens;
        self
    }

    /// Retorna o teto de janela de contexto configurado (em tokens).
    pub fn max_context_tokens(&self) -> u32 {
        self.max_context_tokens
    }

    fn url(&self, path: &str) -> String {
        let deployment = if path == "embeddings" {
            &self.embedding_deployment
        } else {
            &self.deployment
        };
        format!(
            "{}/openai/deployments/{}/{}?api-version={}",
            self.endpoint, deployment, path, self.api_version
        )
    }

    async fn post_json<T: for<'de> Deserialize<'de>>(
        &self,
        url: &str,
        body: &impl Serialize,
    ) -> Result<T, String> {
        let req = arkhe_telemetry::apply_w3c_trace_headers(
            self.client
                .post(url)
                .header("api-key", &self.api_key)
                .json(body),
            |builder, name| {
                builder
                    .try_clone()
                    .and_then(|cloned| cloned.build().ok())
                    .is_some_and(|built| built.headers().contains_key(name))
            },
            |builder, name, value| builder.header(name, value),
        );
        let resp = req.send().await.map_err(|e| format!("transport: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("upstream status {status}"));
        }
        let raw = crate::custody_client::read_bounded_body(resp, MAX_AZURE_RESPONSE_BYTES).await?;
        arkhe_rag::from_strict_json_slice(&raw).map_err(|e| format!("parse: {e}"))
    }
}

#[async_trait]
impl LlmProvider for AzureOpenAiProvider {
    async fn answer(&self, query: &str, chunks: &[StoredChunk]) -> Result<GeneratedAnswer, String> {
        let context = chunks
            .iter()
            .map(|c| format!("[{}] {}", c.id, c.text))
            .collect::<Vec<_>>()
            .join("\n");
        let system = "Answer ONLY with a JSON object {\"answer\": string, \"claims\": \
                      [{\"text\": string, \"evidence_id\": string}]}. Every claim must cite one of \
                      the provided chunk ids. Use only facts present in the context.";
        let user = format!("Context:\n{context}\n\nQuestion: {query}");
        validate_azure_prompt_budget(
            system,
            &user,
            AZURE_MAX_OUTPUT_TOKENS,
            self.max_context_tokens,
        )?;
        let body = ChatRequest {
            messages: vec![
                Message {
                    role: "system",
                    content: system.into(),
                },
                Message {
                    role: "user",
                    content: user,
                },
            ],
            temperature: 0.0,
            max_tokens: AZURE_MAX_OUTPUT_TOKENS,
            response_format: ResponseFormat {
                kind: "json_object",
            },
        };
        let parsed: ChatResponse = self.post_json(&self.url("chat/completions"), &body).await?;
        let choice = parsed.choices.into_iter().next().ok_or("no choices")?;
        validate_azure_finish_reason(choice.finish_reason.as_deref())?;
        if choice
            .message
            .tool_calls
            .as_ref()
            .is_some_and(|t| t.as_array().is_none_or(|a| !a.is_empty()))
        {
            return Err("azure: tool_calls não permitidos em inferência grounded".into());
        }
        let content = choice
            .message
            .content
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "azure: message.content ausente ou vazio".to_string())?;
        let answer: AnswerJson =
            arkhe_rag::from_strict_json_str(&content).map_err(|e| format!("answer json: {e}"))?;
        if answer.claims.is_empty() {
            return Err("model returned no claims; refusing unverifiable answer".into());
        }
        Ok(GeneratedAnswer {
            answer: answer.answer,
            claims: answer.claims,
        })
    }
}

#[async_trait]
impl crate::pipeline::Embedder for AzureOpenAiProvider {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, String> {
        let parsed: EmbeddingResponse = self
            .post_json(
                &self.url("embeddings"),
                &EmbeddingRequest {
                    input: text,
                    dimensions: 1536,
                },
            )
            .await?;
        let embedding = parsed
            .data
            .into_iter()
            .next()
            .map(|d| d.embedding)
            .ok_or_else(|| "no embedding".to_string())?;
        if embedding.len() != 1536 {
            return Err(format!(
                "embedding dimension: expected 1536, got {}",
                embedding.len()
            ));
        }
        if embedding.iter().any(|v| !v.is_finite()) {
            return Err("embedding contains non-finite values".into());
        }
        Ok(embedding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn azure_openai_provider_propagates_w3c_trace_headers() {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tracing::Instrument;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-ask-azure-test", "info").await;
            })
            .await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock Azure OpenAI");
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let captured_clone = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let text = String::from_utf8_lossy(&raw);
            let head = text.split("\r\n\r\n").next().unwrap_or("");
            let mut headers = HashMap::new();
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            *captured_clone.lock().unwrap() = headers;

            let body = r#"{"choices":[{"message":{"content":"{\"answer\":\"ok\",\"claims\":[{\"text\":\"fato\",\"evidence_id\":\"c1\"}]}"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });

        let provider = AzureOpenAiProvider::new(
            &format!("http://{addr}"),
            "gpt-4o",
            "2024-10-21",
            "test-api-key",
        )
        .expect("construir AzureOpenAiProvider");

        let expected_trace_id = "abcdef0123456789abcdef0123456789";
        let expected_tracestate = "arkhe=azure-openai";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), expected_tracestate.to_string());
        let span = tracing::info_span!("arkhe_ask.azure.post_json");
        arkhe_telemetry::restore_parent(&span, &incoming);

        let chunk = StoredChunk {
            id: "c1".into(),
            tenant_id: "tenant-1".into(),
            text: "fato verificável".into(),
        };
        let answer = provider
            .answer("qual é o fato?", &[chunk])
            .instrument(span)
            .await
            .expect("AzureOpenAiProvider::answer deve suceder");
        assert_eq!(answer.answer, "ok");
        server.await.unwrap();

        let headers = captured.lock().unwrap();
        let tp = headers.get("traceparent").cloned().unwrap_or_default();
        assert!(
            tp.starts_with(&format!("00-{expected_trace_id}-")),
            "AzureOpenAiProvider::post_json deve propagar traceparent W3C, obtido: {tp:?}"
        );
        assert_eq!(
            headers.get("tracestate").map(String::as_str),
            Some(expected_tracestate),
            "AzureOpenAiProvider::post_json deve propagar tracestate W3C"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn azure_openai_provider_rejects_oversized_response_fail_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let valid_json = r#"{"choices":[{"message":{"content":"{\"answer\":\"ok\",\"claims\":[{\"text\":\"fato\",\"evidence_id\":\"c1\"}]}"}}]}"#;
        let oversized_body = format!("{}{valid_json}", " ".repeat(MAX_AZURE_RESPONSE_BYTES + 1));

        for (label, use_content_length) in [("content-length", true), ("chunked-stream", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock Azure OpenAI oversized");
            let addr = listener.local_addr().unwrap();
            let payload = oversized_body.clone().into_bytes();

            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.len() < 16 * 1024 {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }

                if use_content_length {
                    let resp_head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    if stream.write_all(resp_head.as_bytes()).await.is_ok() {
                        let _ = stream.write_all(&payload).await;
                    }
                } else {
                    let resp_head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    if stream.write_all(resp_head.as_bytes()).await.is_ok() {
                        for chunk in payload.chunks(64 * 1024) {
                            let header = format!("{:x}\r\n", chunk.len());
                            if stream.write_all(header.as_bytes()).await.is_err()
                                || stream.write_all(chunk).await.is_err()
                                || stream.write_all(b"\r\n").await.is_err()
                            {
                                break;
                            }
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                    }
                }
            });

            let provider = AzureOpenAiProvider::new(
                &format!("http://{addr}"),
                "gpt-4o",
                "2024-10-21",
                "test-api-key",
            )
            .expect("construir AzureOpenAiProvider");

            let chunk = StoredChunk {
                id: "c1".into(),
                tenant_id: "tenant-1".into(),
                text: "fato verificável".into(),
            };
            let err = provider
                .answer("qual é o fato?", &[chunk])
                .await
                .expect_err(
                    "AzureOpenAiProvider::post_json deve rejeitar resposta acima de MAX_AZURE_RESPONSE_BYTES",
                );
            assert!(
                err.contains("exceeds maximum allowed size"),
                "AzureOpenAiProvider ({label}) deve falhar por excesso de tamanho, obtido: {err}"
            );

            server.await.unwrap();
        }
    }
}
