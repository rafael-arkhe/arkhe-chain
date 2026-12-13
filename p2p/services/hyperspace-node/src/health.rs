//! Servidor HTTP leve em loopback para sondas `/healthz` e `/readyz` do `hyperspace-node`.

use serde_json::json;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const PROBE_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Estado compartilhado de prontidão do processo `hyperspace-node`.
#[derive(Clone)]
pub struct HyperspaceHealthState {
    ready: Arc<AtomicBool>,
}

impl HyperspaceHealthState {
    pub fn new(ready: bool) -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
        }
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

/// Inicia a tarefa HTTP em loopback servindo `/healthz` e `/readyz`.
/// Retorna o endereço real vinculado e o `JoinHandle` da tarefa.
pub async fn spawn_loopback_health_server(
    bind_addr: SocketAddr,
    state: HyperspaceHealthState,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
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
        let state = HyperspaceHealthState::new(false);
        let (addr, handle) =
            spawn_loopback_health_server("127.0.0.1:0".parse().unwrap(), state.clone())
                .await
                .unwrap();

        let (status, body) = get_probe(addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ok");

        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);

        state.set_ready(true);
        let (status, body) = get_probe(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);

        handle.abort();
    }
}
