//! Configuracao declarativa (TOML/YAML) do `arkhe-health-agent`.

use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path, time::Duration};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:9091";
pub const DEFAULT_PROBE_INTERVAL_MS: u64 = 5_000;
pub const MIN_PROBE_INTERVAL_MS: u64 = 100;
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_HEARTBEAT_MAX_AGE_SECS: u64 = 15;
pub const DEFAULT_HEARTBEAT_MAX_FUTURE_SKEW_SECS: u64 = 5;
pub const MAX_HEARTBEAT_FUTURE_SKEW_SECS: u64 = 60;
pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 1_000;

/// Escopo em que uma sonda e avaliada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProbeScope {
    Liveness,
    #[default]
    Readiness,
    Both,
}

impl ProbeScope {
    pub fn applies_to_liveness(self) -> bool {
        matches!(self, ProbeScope::Liveness | ProbeScope::Both)
    }

    pub fn applies_to_readiness(self) -> bool {
        matches!(self, ProbeScope::Readiness | ProbeScope::Both)
    }
}

/// Manifesto declarativo principal carregado a partir de TOML ou YAML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Nome logico do servico monitorado (ex.: `arkhe-broker-daemon`, `arkhe-ask`).
    pub service: String,
    /// Endereco de escuta HTTP para `/healthz` e `/readyz`.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Intervalo entre ciclos de sondagem em milissegundos (cache das respostas).
    #[serde(default = "default_probe_interval_ms")]
    pub probe_interval_ms: u64,
    /// Janela de encerramento gracioso em milissegundos apos SIGTERM/SIGINT.
    #[serde(default = "default_shutdown_grace_ms")]
    pub shutdown_grace_ms: u64,
    /// Lista de sondas externas executadas em paralelo a cada ciclo.
    #[serde(default)]
    pub probes: Vec<ProbeSpec>,
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_owned()
}

fn default_probe_interval_ms() -> u64 {
    DEFAULT_PROBE_INTERVAL_MS
}

fn default_shutdown_grace_ms() -> u64 {
    DEFAULT_SHUTDOWN_GRACE_MS
}

fn default_probe_timeout_ms() -> u64 {
    DEFAULT_PROBE_TIMEOUT_MS
}

fn default_http_method() -> String {
    "GET".to_owned()
}

fn default_http_status_min() -> u16 {
    200
}

fn default_http_status_max() -> u16 {
    299
}

fn default_pg_query() -> String {
    "SELECT 1".to_owned()
}

fn default_heartbeat_max_age_secs() -> u64 {
    DEFAULT_HEARTBEAT_MAX_AGE_SECS
}

fn default_max_future_skew_secs() -> u64 {
    DEFAULT_HEARTBEAT_MAX_FUTURE_SKEW_SECS
}

/// Especificacao declarativa de uma sonda individual.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub name: String,
    #[serde(default)]
    pub scope: ProbeScope,
    #[serde(default = "default_probe_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(flatten)]
    pub target: ProbeTarget,
}

/// Tipo de sonda suportado pelo agente.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProbeTarget {
    Http {
        url: String,
        #[serde(default = "default_http_method")]
        method: String,
        #[serde(default = "default_http_status_min")]
        expected_status_min: u16,
        #[serde(default = "default_http_status_max")]
        expected_status_max: u16,
        #[serde(default)]
        expected_body_contains: Option<String>,
    },
    Tcp {
        address: String,
    },
    Unix {
        path: String,
        #[serde(default)]
        payload: Option<String>,
        #[serde(default)]
        expected_response_contains: Option<String>,
    },
    Postgres {
        /// String de conexao direta (preferir `dsn_env` em producao).
        #[serde(default)]
        dsn: Option<String>,
        /// Nome da variavel de ambiente contendo o DSN com papel somente leitura.
        #[serde(default)]
        dsn_env: Option<String>,
        /// Consulta de conectividade somente leitura (padrao: `SELECT 1`).
        #[serde(default = "default_pg_query")]
        query: String,
    },
    Heartbeat {
        path: String,
        #[serde(default = "default_heartbeat_max_age_secs")]
        max_age_secs: u64,
        #[serde(default = "default_max_future_skew_secs")]
        max_future_skew_secs: u64,
    },
}

impl AgentConfig {
    /// Carrega e valida um manifesto TOML ou YAML a partir do disco.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("falha ao ler configuracao {}: {e}", path.display()))?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase());
        let cfg = match ext.as_deref() {
            Some("yaml") | Some("yml") => Self::parse_yaml(&raw)?,
            Some("toml") => Self::parse_toml(&raw)?,
            _ => Self::parse_toml(&raw).or_else(|_| Self::parse_yaml(&raw))?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        toml::from_str(raw).map_err(|e| format!("erro ao interpretar manifesto TOML: {e}"))
    }

    pub fn parse_yaml(raw: &str) -> Result<Self, String> {
        serde_yml::from_str(raw).map_err(|e| format!("erro ao interpretar manifesto YAML: {e}"))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.service.trim().is_empty() {
            return Err("campo 'service' nao pode ser vazio".into());
        }
        let _: SocketAddr = self
            .listen
            .parse()
            .map_err(|e| format!("endereco 'listen' invalido '{}': {e}", self.listen))?;
        if self.probe_interval_ms < MIN_PROBE_INTERVAL_MS {
            return Err(format!(
                "probe_interval_ms ({}) deve ser >= {MIN_PROBE_INTERVAL_MS}",
                self.probe_interval_ms
            ));
        }
        if self.probes.is_empty() {
            return Err("manifesto deve declarar ao menos uma sonda em 'probes'".into());
        }
        for probe in &self.probes {
            if probe.name.trim().is_empty() {
                return Err("nome de sonda nao pode ser vazio".into());
            }
            if probe.timeout_ms == 0 {
                return Err(format!("sonda '{}' deve ter timeout_ms > 0", probe.name));
            }
            match &probe.target {
                ProbeTarget::Http {
                    url,
                    expected_status_min,
                    expected_status_max,
                    ..
                } => {
                    if !url.starts_with("http://") && !url.starts_with("https://") {
                        return Err(format!(
                            "sonda HTTP '{}' requer URL http:// ou https://",
                            probe.name
                        ));
                    }
                    if expected_status_min > expected_status_max {
                        return Err(format!(
                            "sonda HTTP '{}': expected_status_min > expected_status_max",
                            probe.name
                        ));
                    }
                }
                ProbeTarget::Tcp { address } => {
                    if address.trim().is_empty() || !address.contains(':') {
                        return Err(format!(
                            "sonda TCP '{}' requer endereco no formato host:porta",
                            probe.name
                        ));
                    }
                }
                ProbeTarget::Unix { path, .. } => {
                    if path.trim().is_empty() {
                        return Err(format!("sonda Unix '{}' requer campo 'path'", probe.name));
                    }
                }
                ProbeTarget::Postgres {
                    dsn,
                    dsn_env,
                    query,
                } => {
                    if dsn.as_deref().unwrap_or("").trim().is_empty()
                        && dsn_env.as_deref().unwrap_or("").trim().is_empty()
                    {
                        return Err(format!(
                            "sonda Postgres '{}' requer 'dsn' ou 'dsn_env'",
                            probe.name
                        ));
                    }
                    validate_readonly_sql_query(query)
                        .map_err(|e| format!("sonda Postgres '{}': {e}", probe.name))?;
                }
                ProbeTarget::Heartbeat {
                    path,
                    max_age_secs,
                    max_future_skew_secs,
                } => {
                    if path.trim().is_empty() {
                        return Err(format!(
                            "sonda Heartbeat '{}' requer campo 'path'",
                            probe.name
                        ));
                    }
                    if *max_age_secs == 0 {
                        return Err(format!(
                            "sonda Heartbeat '{}' requer max_age_secs > 0",
                            probe.name
                        ));
                    }
                    if *max_future_skew_secs > MAX_HEARTBEAT_FUTURE_SKEW_SECS {
                        return Err(format!(
                            "sonda Heartbeat '{}' requer max_future_skew_secs <= {MAX_HEARTBEAT_FUTURE_SKEW_SECS}",
                            probe.name
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn probe_interval(&self) -> Duration {
        Duration::from_millis(self.probe_interval_ms)
    }
}

/// Garante que a sonda PostgreSQL execute apenas consultas SELECT simples e somente leitura.
pub fn validate_readonly_sql_query(query: &str) -> Result<(), String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("consulta SQL vazia".into());
    }
    if trimmed.contains(';') {
        return Err("consulta SQL nao pode conter ponto e virgula".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("SELECT ") {
        return Err("consulta SQL deve iniciar com SELECT".into());
    }
    const FORBIDDEN: &[&str] = &[
        "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE", "CREATE", "GRANT", "REVOKE",
        "COPY", "CALL", "DO ",
    ];
    for kw in FORBIDDEN {
        if upper.contains(kw) {
            return Err(format!(
                "palavra-chave proibida em sonda somente leitura: {kw}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml_and_yaml_manifests() {
        let toml_raw = r#"
service = "arkhe-broker-daemon"
listen = "127.0.0.1:9091"
probe_interval_ms = 5000

[[probes]]
name = "ipc-socket"
type = "unix"
scope = "both"
path = "/run/arkhe/broker.sock"
payload = '{"command":"status"}'
expected_response_contains = '"ok":true'
timeout_ms = 1000

[[probes]]
name = "db"
type = "postgres"
scope = "readiness"
dsn_env = "ARKHE_HEALTH_DATABASE_URL"
query = "SELECT 1"
"#;
        let cfg = AgentConfig::parse_toml(toml_raw).expect("valid toml");
        cfg.validate().expect("valid config");
        assert_eq!(cfg.service, "arkhe-broker-daemon");
        assert_eq!(cfg.probes.len(), 2);

        let yaml_raw = r#"
service: arkhe-ask
listen: 127.0.0.1:9091
probe_interval_ms: 3000
probes:
  - name: http-health
    type: http
    scope: liveness
    url: http://127.0.0.1:3000/healthz
    timeout_ms: 1000
  - name: relay-heartbeat
    type: heartbeat
    scope: readiness
    path: /tmp/arkhe-ask.heartbeat
    max_age_secs: 10
"#;
        let ycfg = AgentConfig::parse_yaml(yaml_raw).expect("valid yaml");
        ycfg.validate().expect("valid yaml config");
        assert_eq!(ycfg.service, "arkhe-ask");
        assert_eq!(ycfg.probes.len(), 2);
    }

    #[test]
    fn rejects_mutating_sql_queries() {
        assert!(validate_readonly_sql_query("SELECT 1").is_ok());
        assert!(validate_readonly_sql_query("DELETE FROM users").is_err());
        assert!(validate_readonly_sql_query("SELECT 1; DROP TABLE x").is_err());
    }

    #[test]
    fn heartbeat_max_future_skew_secs_defaults_and_rejects_above_ceiling() {
        let default_toml = r#"
service = "arkhe-ask"

[[probes]]
name = "hb-default"
type = "heartbeat"
path = "/tmp/arkhe.heartbeat"
"#;
        let cfg = AgentConfig::parse_toml(default_toml).expect("valid default heartbeat toml");
        cfg.validate().expect("default heartbeat config is valid");
        match &cfg.probes[0].target {
            ProbeTarget::Heartbeat {
                max_age_secs,
                max_future_skew_secs,
                ..
            } => {
                assert_eq!(*max_age_secs, DEFAULT_HEARTBEAT_MAX_AGE_SECS);
                assert_eq!(
                    *max_future_skew_secs,
                    DEFAULT_HEARTBEAT_MAX_FUTURE_SKEW_SECS
                );
            }
            other => panic!("esperava ProbeTarget::Heartbeat, obteve {other:?}"),
        }

        for allowed in [0u64, 5, MAX_HEARTBEAT_FUTURE_SKEW_SECS] {
            let valid_toml = format!(
                r#"
service = "arkhe-ask"

[[probes]]
name = "hb-boundary"
type = "heartbeat"
path = "/tmp/arkhe.heartbeat"
max_future_skew_secs = {allowed}
"#
            );
            let cfg = AgentConfig::parse_toml(&valid_toml).expect("valid boundary toml");
            cfg.validate()
                .unwrap_or_else(|e| panic!("max_future_skew_secs={allowed} deve ser aceito: {e}"));
        }

        let invalid_toml = format!(
            r#"
service = "arkhe-ask"

[[probes]]
name = "hb-excessive-skew"
type = "heartbeat"
path = "/tmp/arkhe.heartbeat"
max_future_skew_secs = {}
"#,
            MAX_HEARTBEAT_FUTURE_SKEW_SECS + 1
        );
        let invalid_cfg = AgentConfig::parse_toml(&invalid_toml).expect("parses toml");
        let err = invalid_cfg
            .validate()
            .expect_err("max_future_skew_secs > 60 deve ser rejeitado");
        assert!(
            err.contains("max_future_skew_secs"),
            "mensagem de erro inesperada: {err}"
        );
    }
}
