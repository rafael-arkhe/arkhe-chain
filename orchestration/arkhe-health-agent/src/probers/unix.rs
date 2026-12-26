use crate::{
    config::ProbeScope,
    probers::{ProbeOutcome, Prober, MAX_UNIX_PROBE_RESPONSE_BYTES},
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
}

impl UnixProber {
    pub fn new(
        name: String,
        scope: ProbeScope,
        timeout: Duration,
        path: String,
        payload: Option<String>,
        expected_response_contains: Option<String>,
    ) -> Self {
        Self {
            name,
            scope,
            timeout,
            path,
            payload,
            expected_response_contains,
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
                io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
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
                let limited = stream.take((MAX_UNIX_PROBE_RESPONSE_BYTES + 1) as u64);
                let mut reader = BufReader::new(limited);
                let mut buf = Vec::new();
                match reader.read_until(b'\n', &mut buf).await {
                    Ok(0) => {
                        return ProbeOutcome::fail(format!(
                            "socket Unix {} encerrou sem resposta",
                            self.path
                        ));
                    }
                    Ok(_) => {
                        if buf.len() > MAX_UNIX_PROBE_RESPONSE_BYTES {
                            return ProbeOutcome::fail(format!(
                                "resposta do socket Unix {} excedeu limite de {MAX_UNIX_PROBE_RESPONSE_BYTES} bytes",
                                self.path
                            ));
                        }
                        let line = match String::from_utf8(buf) {
                            Ok(text) => text,
                            Err(err) => {
                                return ProbeOutcome::fail(format!(
                                    "resposta do socket Unix {} contem UTF-8 invalido: {err}",
                                    self.path
                                ));
                            }
                        };
                        if let Some(needle) = &self.expected_response_contains {
                            if !line.contains(needle) {
                                return ProbeOutcome::fail(format!(
                                    "resposta Unix IPC nao contem trecho esperado '{needle}'"
                                ));
                            }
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
