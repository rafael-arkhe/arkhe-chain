use crate::{
    config::ProbeScope,
    probers::{validate_required_components, ProbeOutcome, Prober},
};
use async_trait::async_trait;
use reqwest::{Client, Method};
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
    required_components: Vec<String>,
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
        required_components: Vec<String>,
    ) -> Result<Self, String> {
        let method = Method::from_bytes(method.trim().as_bytes())
            .map_err(|e| format!("metodo HTTP invalido '{method}': {e}"))?;
        let client = Client::builder()
            .timeout(timeout)
            .pool_max_idle_per_host(1)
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
            required_components,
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
        let resp = match self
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
        if self.expected_body_contains.is_some() || !self.required_components.is_empty() {
            let body = match resp.text().await {
                Ok(body) => body,
                Err(err) => {
                    return ProbeOutcome::fail(format!("falha ao ler corpo HTTP: {err}"));
                }
            };
            if let Some(needle) = &self.expected_body_contains {
                if !body.contains(needle) {
                    return ProbeOutcome::fail(format!(
                        "corpo HTTP nao contem trecho esperado '{needle}'"
                    ));
                }
            }
            if let Err(err) = validate_required_components(&body, &self.required_components) {
                return ProbeOutcome::fail(err);
            }
        }
        ProbeOutcome::ok(format!("HTTP {status}"))
    }
}
