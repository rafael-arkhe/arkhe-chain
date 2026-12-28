use crate::{
    config::ProbeScope,
    probers::{ProbeOutcome, Prober, MAX_HEARTBEAT_FILE_BYTES},
};
use async_trait::async_trait;
use chrono::DateTime;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{fs::File, io::AsyncReadExt};

pub struct HeartbeatProber {
    name: String,
    scope: ProbeScope,
    timeout: Duration,
    path: String,
    max_age_secs: u64,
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
        let file = match File::open(&self.path).await {
            Ok(f) => f,
            Err(err) => {
                return ProbeOutcome::fail(format!(
                    "arquivo de heartbeat {} indisponivel: {err}",
                    self.path
                ));
            }
        };

        let meta = match file.metadata().await {
            Ok(m) => m,
            Err(err) => {
                return ProbeOutcome::fail(format!(
                    "falha ao ler metadados do heartbeat {}: {err}",
                    self.path
                ));
            }
        };

        if !meta.is_file() {
            return ProbeOutcome::fail(format!(
                "caminho de heartbeat {} nao e arquivo regular",
                self.path
            ));
        }

        if meta.len() > MAX_HEARTBEAT_FILE_BYTES as u64 {
            return ProbeOutcome::fail(format!(
                "arquivo de heartbeat {} excedeu limite de {MAX_HEARTBEAT_FILE_BYTES} bytes",
                self.path
            ));
        }

        let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_HEARTBEAT_FILE_BYTES));
        let mut limited = file.take((MAX_HEARTBEAT_FILE_BYTES + 1) as u64);
        if let Err(err) = limited.read_to_end(&mut buf).await {
            return ProbeOutcome::fail(format!(
                "falha ao ler arquivo de heartbeat {}: {err}",
                self.path
            ));
        }

        if buf.len() > MAX_HEARTBEAT_FILE_BYTES {
            return ProbeOutcome::fail(format!(
                "arquivo de heartbeat {} excedeu limite de {MAX_HEARTBEAT_FILE_BYTES} bytes",
                self.path
            ));
        }

        let content = match String::from_utf8(buf) {
            Ok(text) => text,
            Err(err) => {
                return ProbeOutcome::fail(format!(
                    "arquivo de heartbeat {} contem UTF-8 invalido: {err}",
                    self.path
                ));
            }
        };

        let ts = if content.trim().is_empty() {
            match meta.modified() {
                Ok(mtime) => match mtime.duration_since(UNIX_EPOCH) {
                    Ok(d) => d.as_secs() as i64,
                    Err(err) => {
                        return ProbeOutcome::fail(format!(
                            "mtime do heartbeat {} anterior a UNIX_EPOCH: {err}",
                            self.path
                        ));
                    }
                },
                Err(err) => {
                    return ProbeOutcome::fail(format!(
                        "falha ao ler mtime do heartbeat {}: {err}",
                        self.path
                    ));
                }
            }
        } else {
            match parse_heartbeat_timestamp(&content) {
                Some(t) => t,
                None => {
                    return ProbeOutcome::fail(format!(
                        "conteudo de heartbeat invalido em {}",
                        self.path
                    ));
                }
            }
        };

        let now = unix_now_secs();
        let max_future_skew = i64::try_from(self.max_future_skew_secs).unwrap_or(i64::MAX);
        if ts > now.saturating_add(max_future_skew) {
            let skew = ts.saturating_sub(now);
            return ProbeOutcome::fail(format!(
                "heartbeat no futuro em {skew}s (tolerancia {}s)",
                self.max_future_skew_secs
            ));
        }

        let age = now.saturating_sub(ts).max(0);
        let max_age = i64::try_from(self.max_age_secs).unwrap_or(i64::MAX);
        if age > max_age {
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

    #[tokio::test]
    async fn rejects_directory_and_invalid_utf8_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let dir_prober = HeartbeatProber::new(
            "hb-dir".into(),
            ProbeScope::Readiness,
            Duration::from_secs(1),
            dir.path().display().to_string(),
            5,
            5,
        );
        let dir_outcome = dir_prober.check().await;
        assert!(!dir_outcome.ok);

        let invalid_utf8_path = dir.path().join("invalid-utf8.heartbeat");
        std::fs::write(&invalid_utf8_path, [0xff, 0xfe, 0xfd]).unwrap();
        let utf8_prober = HeartbeatProber::new(
            "hb-utf8".into(),
            ProbeScope::Readiness,
            Duration::from_secs(1),
            invalid_utf8_path.display().to_string(),
            5,
            5,
        );
        let utf8_outcome = utf8_prober.check().await;
        assert!(!utf8_outcome.ok);
    }
}
