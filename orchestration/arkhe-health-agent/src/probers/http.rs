use crate::{
    config::ProbeScope,
    probers::{ProbeOutcome, Prober, MAX_HTTP_PROBE_BODY_BYTES},
};
use async_trait::async_trait;
use reqwest::{redirect::Policy, Client, Method};
use std::time::Duration;

pub struct HttpProber {
    name: String,
    scope: ProbeScope,
    timeout: Duration,
    url: String,
    method: Method,
    expected_status_min: u16,
    expected_status_max: u16,
    expected_body_contains: Option<String>,
    client: Client,
}

impl HttpProber {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        scope: ProbeScope,
        timeout: Duration,
        url: String,
        method: String,
        expected_status_min: u16,
        expected_status_max: u16,
        expected_body_contains: Option<String>,
    ) -> Result<Self, String> {
        let method = Method::from_bytes(method.trim().as_bytes())
            .map_err(|e| format!("metodo HTTP invalido '{method}': {e}"))?;
        let client = Client::builder()
            .timeout(timeout)
            .pool_max_idle_per_host(1)
            .no_proxy()
            .redirect(Policy::none())
            .build()
            .map_err(|e| format!("falha ao construir cliente HTTP: {e}"))?;
        Ok(Self {
            name,
            scope,
            timeout,
            url,
            method,
            expected_status_min,
            expected_status_max,
            expected_body_contains,
            client,
        })
    }
}

#[async_trait]
impl Prober for HttpProber {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "http"
    }

    fn scope(&self) -> ProbeScope {
        self.scope
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn check(&self) -> ProbeOutcome {
        let mut resp = match self
            .client
            .request(self.method.clone(), &self.url)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => return ProbeOutcome::fail(format!("requisicao HTTP falhou: {err}")),
        };
        let status = resp.status().as_u16();
        if status < self.expected_status_min || status > self.expected_status_max {
            return ProbeOutcome::fail(format!(
                "status HTTP inesperado {status} (esperado {}..={})",
                self.expected_status_min, self.expected_status_max
            ));
        }
        if let Some(needle) = &self.expected_body_contains {
            if let Some(content_len) = resp.content_length() {
                if content_len > MAX_HTTP_PROBE_BODY_BYTES as u64 {
                    return ProbeOutcome::fail(format!(
                        "corpo HTTP excede limite de {MAX_HTTP_PROBE_BODY_BYTES} bytes (Content-Length: {content_len})"
                    ));
                }
            }
            let initial_cap = resp
                .content_length()
                .map(|len| (len as usize).min(MAX_HTTP_PROBE_BODY_BYTES))
                .unwrap_or(0);
            let mut body_bytes = Vec::with_capacity(initial_cap);
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if body_bytes.len().saturating_add(chunk.len()) > MAX_HTTP_PROBE_BODY_BYTES
                        {
                            return ProbeOutcome::fail(format!(
                                "corpo HTTP excedeu limite de {MAX_HTTP_PROBE_BODY_BYTES} bytes"
                            ));
                        }
                        body_bytes.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(err) => {
                        return ProbeOutcome::fail(format!("falha ao ler corpo HTTP: {err}"));
                    }
                }
            }
            let body = match String::from_utf8(body_bytes) {
                Ok(text) => text,
                Err(err) => {
                    return ProbeOutcome::fail(format!("corpo HTTP contem UTF-8 invalido: {err}"));
                }
            };
            if !body.contains(needle) {
                return ProbeOutcome::fail(format!(
                    "corpo HTTP nao contem trecho esperado '{needle}'"
                ));
            }
        }
        ProbeOutcome::ok(format!("HTTP {status}"))
    }
}
