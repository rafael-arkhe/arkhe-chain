//! `arkhe-health-agent` — agente sidecar fora de processo para sondas HTTP `/healthz` e `/readyz`.

pub mod cache;
pub mod config;
pub mod probers;
pub mod server;
