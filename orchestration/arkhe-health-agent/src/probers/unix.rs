use crate::{
    config::ProbeScope,
    probers::{validate_required_components, ProbeOutcome, Prober},
};
use async_trait::async_trait;
use std::time::Duration;

pub struct UnixProber {
    name: String,
    scope: ProbeScope,
    timeout: Duration,
    path: String,
    payload: Option<String>,
    expected_response_contains: Option<String>,
    required_components: Vec<String>,
}

impl UnixProber {
    pub fn new(
        name: String,
        scope: ProbeScope,
        timeout: Duration,
        path: String,
        payload: Option<String>,
        expected_response_contains: Option<String>,
        required_components: Vec<String>,
    ) -> Self {
        Self {
            name,
            scope,
            timeout,
            path,
            payload,
            expected_response_contains,
            required_components,
        }
    }
}

#[async_trait]
impl Prober for UnixProber {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "unix"
    }

    fn scope(&self) -> ProbeScope {
        self.scope
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn check(&self) -> ProbeOutcome {
        #[cfg(unix)]
        {
            use tokio::{
                io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
                net::UnixStream,
            };

            let mut stream = match UnixStream::connect(&self.path).await {
                Ok(s) => s,
                Err(err) => {
                    return ProbeOutcome::fail(format!(
                        "falha ao conectar socket Unix {}: {err}",
                        self.path
                    ));
                }
            };

            if let Some(payload) = &self.payload {
                let mut wire = payload.clone();
                if !wire.ends_with('\n') {
                    wire.push('\n');
                }
                if let Err(err) = stream.write_all(wire.as_bytes()).await {
                    return ProbeOutcome::fail(format!(
                        "falha ao enviar ping no socket Unix {}: {err}",
                        self.path
                    ));
                }
                let _ = stream.flush().await;
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                match reader.read_line(&mut line).await {
                    Ok(0) => {
                        return ProbeOutcome::fail(format!(
                            "socket Unix {} encerrou sem resposta",
                            self.path
                        ));
                    }
                    Ok(_) => {
                        if let Some(needle) = &self.expected_response_contains {
                            if !line.contains(needle) {
                                return ProbeOutcome::fail(format!(
                                    "resposta Unix IPC nao contem trecho esperado '{needle}'"
                                ));
                            }
                        }
                        if let Err(err) =
                            validate_required_components(&line, &self.required_components)
                        {
                            return ProbeOutcome::fail(err);
                        }
                        return ProbeOutcome::ok(format!(
                            "socket Unix {} respondeu ao ping",
                            self.path
                        ));
                    }
                    Err(err) => {
                        return ProbeOutcome::fail(format!(
                            "falha ao ler resposta do socket Unix {}: {err}",
                            self.path
                        ));
                    }
                }
            }

            if !self.required_components.is_empty() {
                return ProbeOutcome::fail(
                    "sonda Unix IPC requer 'payload' para validar required_components",
                );
            }

            ProbeOutcome::ok(format!("socket Unix {} aceitou conexao", self.path))
        }

        #[cfg(not(unix))]
        {
            ProbeOutcome::fail(format!(
                "sonda de socket Unix indisponivel nesta plataforma ({})",
                self.path
            ))
        }
    }
}
