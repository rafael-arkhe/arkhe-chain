//! Fail-closed Unix domain socket IPC client for `arkhe-gate`'s `safety_plane_daemon` (CG-1, CG-5).

use std::path::PathBuf;
use std::time::Duration;

/// Environment variable specifying the `safety_plane_daemon` Unix domain socket path.
pub const SAFETY_PLANE_SOCKET_ENV: &str = "ARKHE_SAFETY_PLANE_SOCKET";

/// Optional environment variable specifying IPC timeout in milliseconds.
pub const SAFETY_PLANE_TIMEOUT_MS_ENV: &str = "ARKHE_SAFETY_PLANE_TIMEOUT_MS";

/// Default IPC timeout (250 ms) before failing closed.
pub const DEFAULT_SAFETY_PLANE_TIMEOUT_MS: u64 = 250;

/// Signed, BLAKE3 hash-chained containment audit receipt returned by `safety_plane_daemon`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SafetyPlaneReceipt {
    pub seq: u64,
    pub entry_hash: String,
    pub prev_hash: String,
    pub signature: String,
    pub public_key: String,
    pub stage: String,
    pub estop_active: bool,
}

/// Live status snapshot returned by `safety_plane_daemon`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SafetyPlaneStatus {
    pub ok: bool,
    pub allowed: bool,
    pub stage: String,
    pub estop_active: bool,
    pub audit_healthy: bool,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub receipt: Option<SafetyPlaneReceipt>,
}

#[derive(serde::Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum WireRequest<'a> {
    Status,
    PreDispatch {
        intent_digest: &'a str,
        action: &'a str,
        principal: &'a str,
    },
    PostExecution {
        intent_digest: &'a str,
        authorization_ref: &'a str,
        outcome: &'a str,
    },
}

/// Fail-closed Unix domain socket client for `safety_plane_daemon`.
///
/// Any missing socket configuration, connection failure, timeout, malformed JSON,
/// active E-stop, non-nominal watchdog stage, or unhealthy audit log results in
/// an `Err(...)` that blocks actuation authorization.
#[derive(Debug, Clone)]
pub struct SafetyPlaneIpcClient {
    socket_path: Option<PathBuf>,
    timeout: Duration,
}

impl SafetyPlaneIpcClient {
    pub fn new(socket_path: PathBuf, timeout: Duration) -> Self {
        Self {
            socket_path: Some(socket_path),
            timeout,
        }
    }

    /// Constructs an unconfigured client that always fails closed.
    pub fn unconfigured() -> Self {
        Self {
            socket_path: None,
            timeout: Duration::from_millis(DEFAULT_SAFETY_PLANE_TIMEOUT_MS),
        }
    }

    /// Constructs a client from `ARKHE_SAFETY_PLANE_SOCKET` and `ARKHE_SAFETY_PLANE_TIMEOUT_MS`.
    pub fn from_env() -> Self {
        let timeout_ms = std::env::var(SAFETY_PLANE_TIMEOUT_MS_ENV)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .unwrap_or(DEFAULT_SAFETY_PLANE_TIMEOUT_MS);
        let socket_path = std::env::var(SAFETY_PLANE_SOCKET_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            socket_path,
            timeout: Duration::from_millis(timeout_ms),
        }
    }

    pub fn socket_path(&self) -> Option<&PathBuf> {
        self.socket_path.as_ref()
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn query_status_blocking(&self) -> Result<SafetyPlaneStatus, String> {
        self.send_blocking(&WireRequest::Status)
    }

    pub fn pre_dispatch_blocking(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<SafetyPlaneReceipt, String> {
        let resp = self.send_blocking(&WireRequest::PreDispatch {
            intent_digest,
            action,
            principal,
        })?;
        validate_pre_dispatch(resp)
    }

    pub fn record_post_execution_blocking(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<SafetyPlaneReceipt, String> {
        let resp = self.send_blocking(&WireRequest::PostExecution {
            intent_digest,
            authorization_ref,
            outcome,
        })?;
        validate_post_execution(resp)
    }

    pub async fn query_status(&self) -> Result<SafetyPlaneStatus, String> {
        self.send_async(&WireRequest::Status).await
    }

    pub async fn pre_dispatch(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<SafetyPlaneReceipt, String> {
        let resp = self
            .send_async(&WireRequest::PreDispatch {
                intent_digest,
                action,
                principal,
            })
            .await?;
        validate_pre_dispatch(resp)
    }

    pub async fn record_post_execution(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<SafetyPlaneReceipt, String> {
        let resp = self
            .send_async(&WireRequest::PostExecution {
                intent_digest,
                authorization_ref,
                outcome,
            })
            .await?;
        validate_post_execution(resp)
    }

    fn send_blocking(&self, req: &WireRequest<'_>) -> Result<SafetyPlaneStatus, String> {
        #[cfg(not(unix))]
        {
            let _ = req;
            Err("safety plane Unix socket IPC unsupported on non-Unix platforms".into())
        }
        #[cfg(unix)]
        {
            use std::io::{BufRead, BufReader, Write};
            use std::os::unix::net::UnixStream;

            let socket_path = self
                .socket_path
                .as_ref()
                .ok_or_else(|| "safety plane socket not configured".to_string())?;

            let mut payload = serde_json::to_vec(req)
                .map_err(|e| format!("safety plane request encode failed: {e}"))?;
            payload.push(b'\n');

            let mut stream = UnixStream::connect(socket_path).map_err(|e| {
                format!("safety plane unreachable at {}: {e}", socket_path.display())
            })?;
            stream
                .set_read_timeout(Some(self.timeout))
                .map_err(|e| format!("failed to set safety plane read timeout: {e}"))?;
            stream
                .set_write_timeout(Some(self.timeout))
                .map_err(|e| format!("failed to set safety plane write timeout: {e}"))?;

            stream
                .write_all(&payload)
                .map_err(|e| format!("safety plane write failed: {e}"))?;
            stream
                .flush()
                .map_err(|e| format!("safety plane flush failed: {e}"))?;

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let read = reader
                .read_line(&mut line)
                .map_err(|e| format!("safety plane read failed or timed out: {e}"))?;
            if read == 0 {
                return Err("safety plane disconnected before responding".into());
            }
            serde_json::from_str::<SafetyPlaneStatus>(line.trim())
                .map_err(|e| format!("safety plane returned invalid JSON: {e}"))
        }
    }

    async fn send_async(&self, req: &WireRequest<'_>) -> Result<SafetyPlaneStatus, String> {
        #[cfg(not(unix))]
        {
            let _ = req;
            Err("safety plane Unix socket IPC unsupported on non-Unix platforms".into())
        }
        #[cfg(unix)]
        {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            use tokio::net::UnixStream;

            let socket_path = self
                .socket_path
                .as_ref()
                .ok_or_else(|| "safety plane socket not configured".to_string())?;

            let mut payload = serde_json::to_vec(req)
                .map_err(|e| format!("safety plane request encode failed: {e}"))?;
            payload.push(b'\n');

            let fut = async {
                let mut stream = UnixStream::connect(socket_path).await.map_err(|e| {
                    format!("safety plane unreachable at {}: {e}", socket_path.display())
                })?;
                stream
                    .write_all(&payload)
                    .await
                    .map_err(|e| format!("safety plane write failed: {e}"))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| format!("safety plane flush failed: {e}"))?;

                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let read = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| format!("safety plane read failed: {e}"))?;
                if read == 0 {
                    return Err("safety plane disconnected before responding".to_string());
                }
                serde_json::from_str::<SafetyPlaneStatus>(line.trim())
                    .map_err(|e| format!("safety plane returned invalid JSON: {e}"))
            };

            tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
                format!(
                    "safety plane IPC timed out after {} ms",
                    self.timeout.as_millis()
                )
            })?
        }
    }
}

fn validate_pre_dispatch(resp: SafetyPlaneStatus) -> Result<SafetyPlaneReceipt, String> {
    if !resp.ok
        || !resp.allowed
        || resp.estop_active
        || !resp.audit_healthy
        || resp.stage != "NOMINAL"
    {
        let detail = resp.reason.unwrap_or_else(|| {
            format!(
                "stage={}, estop_active={}, audit_healthy={}",
                resp.stage, resp.estop_active, resp.audit_healthy
            )
        });
        return Err(format!("safety plane vetoed pre-dispatch: {detail}"));
    }
    resp.receipt
        .ok_or_else(|| "safety plane omitted pre-dispatch audit receipt".to_string())
}

fn validate_post_execution(resp: SafetyPlaneStatus) -> Result<SafetyPlaneReceipt, String> {
    if !resp.ok || !resp.audit_healthy {
        let detail = resp.reason.unwrap_or_else(|| {
            format!("stage={}, audit_healthy={}", resp.stage, resp.audit_healthy)
        });
        return Err(format!(
            "safety plane failed post-execution receipt: {detail}"
        ));
    }
    resp.receipt
        .ok_or_else(|| "safety plane omitted post-execution audit receipt".to_string())
}
