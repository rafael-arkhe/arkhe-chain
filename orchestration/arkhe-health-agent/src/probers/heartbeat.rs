use crate::{
    config::ProbeScope,
    probers::{ProbeOutcome, Prober},
};
use async_trait::async_trait;
use chrono::DateTime;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct HeartbeatProber {
    name: String,
    scope: ProbeScope,
    timeout: Duration,
    path: String,
    max_age_secs: u64,
    #[allow(dead_code)]
    max_future_skew_secs: u64,
}

impl HeartbeatProber {
    pub fn new(
        name: String,
        scope: ProbeScope,
        timeout: Duration,
        path: String,
        max_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Self {
        Self {
            name,
            scope,
            timeout,
            path,
            max_age_secs,
            max_future_skew_secs,
        }
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Interpreta o timestamp gravado no arquivo de heartbeat:
/// aceita epoch Unix em segundos, milissegundos (> 1e12) ou RFC3339.
pub fn parse_heartbeat_timestamp(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = trimmed.parse::<i64>() {
        if val > 1_000_000_000_000 {
            return Some(val / 1_000);
        }
        return Some(val);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp());
    }
    None
}

#[async_trait]
impl Prober for HeartbeatProber {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "heartbeat"
    }

    fn scope(&self) -> ProbeScope {
        self.scope
    }

    fn timeout(&self) -> Duration {
        self.timeout
    }

    async fn check(&self) -> ProbeOutcome {
        let content = match tokio::fs::read_to_string(&self.path).await {
            Ok(c) => c,
            Err(err) => {
                return ProbeOutcome::fail(format!(
                    "arquivo de heartbeat {} indisponivel: {err}",
                    self.path
                ));
            }
        };

        let ts = match parse_heartbeat_timestamp(&content) {
            Some(t) => t,
            None => match tokio::fs::metadata(&self.path).await {
                Ok(meta) => match meta.modified() {
                    Ok(mtime) => mtime
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                    Err(err) => {
                        return ProbeOutcome::fail(format!(
                            "falha ao ler mtime do heartbeat {}: {err}",
                            self.path
                        ));
                    }
                },
                Err(err) => {
                    return ProbeOutcome::fail(format!(
                        "falha ao ler metadados do heartbeat {}: {err}",
                        self.path
                    ));
                }
            },
        };

        let now = unix_now_secs();
        let age = now.saturating_sub(ts);
        if age > self.max_age_secs as i64 {
            return ProbeOutcome::fail(format!(
                "heartbeat obsoleto ha {age}s (limite {}s)",
                self.max_age_secs
            ));
        }

        ProbeOutcome::ok(format!(
            "heartbeat fresco ({age}s <= {}s)",
            self.max_age_secs
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_epoch_seconds_millis_and_rfc3339() {
        assert_eq!(parse_heartbeat_timestamp("1765593600\n"), Some(1765593600));
        assert_eq!(parse_heartbeat_timestamp("1765593600123"), Some(1765593600));
        assert_eq!(
            parse_heartbeat_timestamp("2026-12-12T00:00:00Z"),
            Some(1797033600)
        );
        assert_eq!(parse_heartbeat_timestamp("   "), None);
    }
}
