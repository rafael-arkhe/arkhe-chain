//! Servidor HTTP leve em loopback para sondas `/healthz` e `/readyz` do `hyperspace-node`.

use serde_json::json;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PROBE_IO_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_HEARTBEAT_TTL: Duration = Duration::from_secs(10);
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
const MIN_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(10);

type StateCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// Estado compartilhado de prontidão do processo `hyperspace-node`.
#[derive(Clone)]
pub struct HyperspaceHealthState {
    listener_bound: Arc<AtomicBool>,
    started_at: Instant,
    last_heartbeat_ms: Arc<AtomicU64>,
    heartbeat_ttl: Duration,
    state_checks: Arc<Vec<StateCheck>>,
}

impl Default for HyperspaceHealthState {
    fn default() -> Self {
        Self::new()
    }
}

impl HyperspaceHealthState {
    pub fn new() -> Self {
        Self {
            listener_bound: Arc::new(AtomicBool::new(false)),
            started_at: Instant::now(),
            last_heartbeat_ms: Arc::new(AtomicU64::new(0)),
            heartbeat_ttl: DEFAULT_HEARTBEAT_TTL,
            state_checks: Arc::new(Vec::new()),
        }
    }

    pub fn with_heartbeat_ttl(mut self, ttl: Duration) -> Self {
        self.heartbeat_ttl = ttl;
        self
    }

    pub fn with_state_check<F>(mut self, check: F) -> Self
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        let mut checks = (*self.state_checks).clone();
        checks.push(Arc::new(check));
        self.state_checks = Arc::new(checks);
        self
    }

    pub fn set_listener_bound(&self, bound: bool) {
        self.listener_bound.store(bound, Ordering::Release);
    }

    pub fn is_listener_bound(&self) -> bool {
        self.listener_bound.load(Ordering::Acquire)
    }

    pub fn record_heartbeat(&self) {
        let elapsed_ms = self
            .started_at
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128 - 1) as u64;
        self.last_heartbeat_ms
            .store(elapsed_ms + 1, Ordering::Release);
    }

    pub fn is_heartbeat_fresh(&self) -> bool {
        let recorded = self.last_heartbeat_ms.load(Ordering::Acquire);
        if recorded == 0 {
            return false;
        }
        let recorded_ms = recorded - 1;
        let now_ms = self
            .started_at
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128 - 1) as u64;
        let age_ms = now_ms.saturating_sub(recorded_ms);
        let ttl_ms = self.heartbeat_ttl.as_millis().min(u64::MAX as u128) as u64;
        age_ms <= ttl_ms
    }

    pub fn heartbeat_interval(&self) -> Duration {
        let third = self.heartbeat_ttl / 3;
        if third.is_zero() {
            Duration::from_millis(1)
        } else {
            third.clamp(
                MIN_HEARTBEAT_INTERVAL.min(third),
                DEFAULT_HEARTBEAT_INTERVAL,
            )
        }
    }

    pub fn is_ready(&self) -> bool {
        self.is_listener_bound()
            && self.is_heartbeat_fresh()
            && self.state_checks.iter().all(|check| check())
    }
}

/// Inicia a tarefa HTTP em loopback servindo `/healthz` e `/readyz`.
/// Retorna o endereço real vinculado e o `JoinHandle` da tarefa.
pub async fn spawn_loopback_health_server(
    bind_addr: SocketAddr,
    state: HyperspaceHealthState,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    if !bind_addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("health probe bind address must be loopback, got {bind_addr}"),
        ));
    }
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let _ = handle_http_probe(stream, st).await;
            });
        }
    });
    Ok((local_addr, handle))
}

async fn handle_http_probe(
    mut stream: TcpStream,
    state: HyperspaceHealthState,
) -> std::io::Result<()> {
    let (reader_half, mut writer_half) = stream.split();
    let mut reader = BufReader::new(reader_half);
    let mut request_line = String::new();
    let read_res =
        tokio::time::timeout(PROBE_IO_TIMEOUT, reader.read_line(&mut request_line)).await;
    let Ok(Ok(n)) = read_res else {
        return Ok(());
    };
    if n == 0 {
        return Ok(());
    }

    let path = request_line.split_whitespace().nth(1).unwrap_or("/");
    let (status_line, body) = match path {
        "/healthz" => (
            "HTTP/1.1 200 OK",
            json!({
                "status": "ok",
                "service": "hyperspace-node",
            })
            .to_string(),
        ),
        "/readyz" => {
            if state.is_ready() {
                (
                    "HTTP/1.1 200 OK",
                    json!({
                        "ready": true,
                        "service": "hyperspace-node",
                    })
                    .to_string(),
                )
            } else {
                (
                    "HTTP/1.1 503 Service Unavailable",
                    json!({
                        "ready": false,
                        "service": "hyperspace-node",
                    })
                    .to_string(),
                )
            }
        }
        _ => (
            "HTTP/1.1 404 Not Found",
            json!({ "error": "not_found" }).to_string(),
        ),
    };

    let response = format!(
        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ =
        tokio::time::timeout(PROBE_IO_TIMEOUT, writer_half.write_all(response.as_bytes())).await;
    let _ = tokio::time::timeout(PROBE_IO_TIMEOUT, writer_half.flush()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn get_probe(addr: SocketAddr, path: &str) -> (u16, serde_json::Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn loopback_healthz_and_readyz_transition_after_init() {
        let state = HyperspaceHealthState::new();
        let (addr, handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), state.clone())
                .await
                .unwrap();

        let (status, body) = get_probe(addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "hyperspace-node");

        // Before listener bind -> 503
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["service"], "hyperspace-node");

        // Bound without heartbeat -> still 503
        state.set_listener_bound(true);
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);

        // Bound + fresh heartbeat -> 200
        state.record_heartbeat();
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        assert_eq!(body["service"], "hyperspace-node");

        handle.abort();
    }

    #[tokio::test]
    async fn readyz_returns_503_when_heartbeat_expires_or_state_check_fails() {
        let check_ok = Arc::new(AtomicBool::new(true));
        let check_flag = check_ok.clone();
        let state = HyperspaceHealthState::new()
            .with_heartbeat_ttl(Duration::from_millis(30))
            .with_state_check(move || check_flag.load(Ordering::Acquire));

        let (addr, handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), state.clone())
                .await
                .unwrap();

        state.set_listener_bound(true);
        state.record_heartbeat();
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);

        // State check fails -> 503
        check_ok.store(false, Ordering::Release);
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);

        // State check recovers + fresh heartbeat -> 200
        check_ok.store(true, Ordering::Release);
        state.record_heartbeat();
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);

        // Heartbeat expires -> 503
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn spawn_loopback_health_server_rejects_non_loopback_addresses() {
        let state = HyperspaceHealthState::new();
        let err = spawn_loopback_health_server("0.0.0.0:0".parse().unwrap(), state.clone())
            .await
            .expect_err("0.0.0.0 must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let err = spawn_loopback_health_server("192.0.2.1:9101".parse().unwrap(), state)
            .await
            .expect_err("non-loopback IPv4 must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
