use crate::{
    config::ProbeScope,
    probers::{ProbeOutcome, Prober},
};
use async_trait::async_trait;
use std::time::Duration;
use tokio::net::TcpStream;

pub struct TcpProber {
    name: String,
    scope: ProbeScope,
    timeout: Duration,
    address: String,
}

impl TcpProber {
    pub fn new(name: String, scope: ProbeScope, timeout: Duration, address: String) -> Self {
        Self {
            name,
            scope,
            timeout,
            address,
        }
    }
}

#[async_trait]
impl Prober for TcpProber {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "tcp"
    }

    fn scope(&self) -> ProbeScope {
        self.scope
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn check(&self) -> ProbeOutcome {
        match TcpStream::connect(&self.address).await {
            Ok(_) => ProbeOutcome::ok(format!("TCP {} conectado", self.address)),
            Err(err) => {
                ProbeOutcome::fail(format!("falha ao conectar TCP {}: {err}", self.address))
            }
        }
    }
}
