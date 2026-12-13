//! Servidor e cliente IPC sobre Unix domain socket para o serviço verificador isolado.
//!
//! Protocolo JSON delimitado por nova linha (`NDJSON`). A chave privada Ed25519
//! nunca atravessa esta fronteira de IPC; somente a chave pública (`GetPublicKey`) e
//! pacotes assinados [`SignedConstitutionalAttestation`] são retornados.

use std::path::Path;
use std::sync::Arc;

use arkhe_kernel::SignedConstitutionalAttestation;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

use crate::verifier::{AttestationRequest, IsolatedAttestationService};

/// Limite máximo de tamanho de requisição IPC (1 MiB).
pub const MAX_IPC_LINE_BYTES: usize = 1_048_576;

/// Comandos aceitos pelo `arkhe-attestation-daemon` via Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum AttestationIpcCommand {
    Health,
    GetPublicKey,
    Attest { request: Box<AttestationRequest> },
}

/// Resposta estruturada do `arkhe-attestation-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifying_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedConstitutionalAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Inicia o servidor IPC sobre Unix domain socket em `socket_path`.
pub async fn serve_unix_socket(
    socket_path: &Path,
    service: Arc<IsolatedAttestationService>,
) -> std::io::Result<()> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    }

    loop {
        let (stream, _) = listener.accept().await?;
        let svc = Arc::clone(&service);
        tokio::spawn(async move {
            let _ = handle_connection(stream, svc).await;
        });
    }
}

async fn handle_connection(
    stream: UnixStream,
    service: Arc<IsolatedAttestationService>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).await?;
    if bytes == 0 {
        return Ok(());
    }
    let response = if line.len() > MAX_IPC_LINE_BYTES {
        AttestationIpcResponse {
            ok: false,
            verifying_key_hex: None,
            attestation: None,
            error: Some("FAIL_CLOSED: payload IPC excede limite máximo".into()),
        }
    } else {
        match serde_json::from_str::<AttestationIpcCommand>(line.trim()) {
            Ok(AttestationIpcCommand::Health) => AttestationIpcResponse {
                ok: true,
                verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                attestation: None,
                error: None,
            },
            Ok(AttestationIpcCommand::GetPublicKey) => AttestationIpcResponse {
                ok: true,
                verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                attestation: None,
                error: None,
            },
            Ok(AttestationIpcCommand::Attest { request }) => match service.attest(&request) {
                Ok(attestation) => AttestationIpcResponse {
                    ok: true,
                    verifying_key_hex: Some(hex::encode(service.verifying_key().to_bytes())),
                    attestation: Some(attestation),
                    error: None,
                },
                Err(err) => AttestationIpcResponse {
                    ok: false,
                    verifying_key_hex: None,
                    attestation: None,
                    error: Some(err.to_string()),
                },
            },
            Err(err) => AttestationIpcResponse {
                ok: false,
                verifying_key_hex: None,
                attestation: None,
                error: Some(format!("FAIL_CLOSED: comando IPC inválido: {err}")),
            },
        }
    };

    let mut out = serde_json::to_vec(&response).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error\":\"FAIL_CLOSED: erro de serializacao\"}".to_vec()
    });
    out.push(b'\n');
    write_half.write_all(&out).await?;
    write_half.shutdown().await?;
    Ok(())
}

/// Envia um comando IPC ao `arkhe-attestation-daemon` via Unix domain socket.
pub async fn send_ipc_command(
    socket_path: &Path,
    cmd: &AttestationIpcCommand,
) -> Result<AttestationIpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|err| format!("FAIL_CLOSED: serviço de atestação indisponível: {err}"))?;
    let mut encoded = serde_json::to_vec(cmd)
        .map_err(|err| format!("FAIL_CLOSED: falha ao serializar comando IPC: {err}"))?;
    encoded.push(b'\n');
    stream
        .write_all(&encoded)
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao enviar comando IPC: {err}"))?;
    stream
        .shutdown()
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao encerrar escrita IPC: {err}"))?;

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader
        .read_line(&mut response_line)
        .await
        .map_err(|err| format!("FAIL_CLOSED: falha ao ler resposta IPC: {err}"))?;
    serde_json::from_str::<AttestationIpcResponse>(response_line.trim())
        .map_err(|err| format!("FAIL_CLOSED: resposta IPC inválida: {err}"))
}
