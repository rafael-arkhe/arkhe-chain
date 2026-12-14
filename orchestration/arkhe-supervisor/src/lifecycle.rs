//! Runners compartilhados de ciclo de vida para serviços HTTP (Axum) e IPC Unix.
//!
//! Padroniza:
//! - Transição automática de prontidão (`lifecycle` -> `unavailable`) ao iniciar drenagem.
//! - Drenagem limitada por timeout (`drain_timeout`) com aborto de tarefas pendentes excedentes.
//! - Execução garantida do callback assíncrono de `teardown` (fechamento de pools, checkpoint WAL).
//! - Remoção segura de sockets Unix via [`SocketCleanupGuard`] com verificação de inode.

#[cfg(any(feature = "http", all(unix, feature = "unix-ipc")))]
use crate::ShutdownToken;
#[cfg(any(feature = "http", all(unix, feature = "unix-ipc")))]
use arkhe_health::{HealthRegistry, SyncHealthCheck};
#[cfg(any(feature = "http", all(unix, feature = "unix-ipc")))]
use std::future::Future;
#[cfg(any(feature = "http", all(unix, feature = "unix-ipc")))]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
#[cfg(any(feature = "http", all(unix, feature = "unix-ipc")))]
use std::time::Duration;

#[cfg(all(unix, feature = "unix-ipc"))]
use std::os::unix::fs::MetadataExt;
#[cfg(all(unix, feature = "unix-ipc"))]
use std::path::{Path, PathBuf};

/// Relatório retornado ao encerrar [`serve_http_with_lifecycle`].
#[cfg(feature = "http")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpLifecycleReport {
    /// `true` quando todas as requisições HTTP em voo encerraram dentro de `drain_timeout`.
    pub drained_cleanly: bool,
}

/// Relatório retornado ao encerrar [`serve_unix_ipc_with_lifecycle`].
#[cfg(all(unix, feature = "unix-ipc"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixIpcLifecycleReport {
    /// `true` quando todas as conexões IPC em voo encerraram dentro de `drain_timeout`.
    pub drained_cleanly: bool,
    /// Quantidade de tarefas IPC abortadas após expirar `drain_timeout`.
    pub aborted_tasks: usize,
}

/// Guarda RAII que remove o socket Unix do serviço ao ser descartado apenas se o
/// caminho ainda apontar para o mesmo `(dev, ino)` vinculado por este processo.
#[cfg(all(unix, feature = "unix-ipc"))]
#[derive(Debug)]
pub struct SocketCleanupGuard {
    path: PathBuf,
    owned_inode: Option<(u64, u64)>,
}

#[cfg(all(unix, feature = "unix-ipc"))]
impl SocketCleanupGuard {
    /// Captura o `(dev, ino)` atual de `path` para limpeza segura no encerramento.
    pub fn capture(path: PathBuf) -> Self {
        let owned_inode = std::fs::metadata(&path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()));
        Self { path, owned_inode }
    }

    /// Retorna o caminho do socket protegido por este guarda.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(all(unix, feature = "unix-ipc"))]
impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        let Some((dev, ino)) = self.owned_inode else {
            return;
        };
        if let Ok(meta) = std::fs::metadata(&self.path) {
            if meta.dev() == dev && meta.ino() == ino {
                if let Err(err) = std::fs::remove_file(&self.path) {
                    tracing::warn!(
                        socket = %self.path.display(),
                        error = %err,
                        "falha ao remover socket Unix durante limpeza de encerramento"
                    );
                }
            }
        }
    }
}

/// Registra no [`HealthRegistry`] a sonda de estado de drenagem (`lifecycle`).
///
/// Retorna `ComponentStatus::Unavailable` assim que `draining` é ativado ou o
/// [`ShutdownToken`] é cancelado.
#[cfg(any(feature = "http", all(unix, feature = "unix-ipc")))]
fn attach_lifecycle_check(
    health: &mut HealthRegistry,
    draining: Arc<AtomicBool>,
    shutdown: ShutdownToken,
) {
    health.register(SyncHealthCheck::new("lifecycle", move || {
        !draining.load(Ordering::SeqCst) && !shutdown.is_cancelled()
    }));
}

/// Executa um servidor HTTP Axum com ciclo de vida padronizado:
/// 1. Registra sonda de drenagem (`lifecycle`) no [`HealthRegistry`] e acopla `/healthz` e `/readyz`.
/// 2. Ao receber cancelamento via `shutdown`, alterna prontidão para indisponível (`503`).
/// 3. Drena conexões HTTP ativas até o limite `drain_timeout`, abortando tarefas presas após o prazo.
/// 4. Executa o callback assíncrono `teardown` (ex.: `PgPool::close()`).
#[cfg(feature = "http")]
pub async fn serve_http_with_lifecycle<F, Fut>(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    mut health: HealthRegistry,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
    teardown: F,
) -> std::io::Result<HttpLifecycleReport>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    let service_name = health.service_name().to_string();
    let draining = Arc::new(AtomicBool::new(false));
    attach_lifecycle_check(&mut health, Arc::clone(&draining), shutdown.clone());

    let health = Arc::new(health);
    let router = app.merge(arkhe_health::axum::router(health));

    let (graceful_tx, graceful_rx) = tokio::sync::oneshot::channel::<()>();
    let mut server_handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = graceful_rx.await;
            })
            .await
    });

    let mut server_res: Option<std::io::Result<()>> = None;
    let mut drained_cleanly = true;

    tokio::select! {
        _ = shutdown.cancelled() => {
            draining.store(true, Ordering::SeqCst);
            tracing::info!(
                service = %service_name,
                timeout_ms = drain_timeout.as_millis() as u64,
                "sinal de encerramento recebido; iniciando drenagem HTTP"
            );
            let _ = graceful_tx.send(());

            match tokio::time::timeout(drain_timeout, &mut server_handle).await {
                Ok(Ok(res)) => {
                    server_res = Some(res);
                }
                Ok(Err(join_err)) => {
                    tracing::error!(
                        service = %service_name,
                        error = %join_err,
                        "tarefa do servidor HTTP falhou durante drenagem"
                    );
                    drained_cleanly = false;
                }
                Err(_) => {
                    tracing::warn!(
                        service = %service_name,
                        timeout_ms = drain_timeout.as_millis() as u64,
                        "timeout de drenagem HTTP expirado; abortando conexões restantes"
                    );
                    server_handle.abort();
                    let _ = server_handle.await;
                    drained_cleanly = false;
                }
            }
        }
        joined = &mut server_handle => {
            draining.store(true, Ordering::SeqCst);
            match joined {
                Ok(res) => server_res = Some(res),
                Err(join_err) => {
                    tracing::error!(
                        service = %service_name,
                        error = %join_err,
                        "tarefa do servidor HTTP encerrou inesperadamente"
                    );
                    drained_cleanly = false;
                }
            }
        }
    }

    tracing::info!(service = %service_name, "executando callback de teardown do serviço HTTP");
    teardown().await;

    if let Some(Err(err)) = server_res {
        return Err(err);
    }

    Ok(HttpLifecycleReport { drained_cleanly })
}

/// Executa um servidor IPC sobre Unix domain socket com ciclo de vida padronizado:
/// 1. Captura [`SocketCleanupGuard`] para remover o arquivo de socket ao encerrar.
/// 2. Registra sonda de drenagem (`lifecycle`) no [`HealthRegistry`], entregue a cada conexão.
/// 3. Rastreia conexões ativas em `JoinSet`, interrompe novos `accept()` ao receber `shutdown`,
///    drena até `drain_timeout` (abortando tarefas excedentes) e executa `teardown`.
#[cfg(all(unix, feature = "unix-ipc"))]
pub async fn serve_unix_ipc_with_lifecycle<H, HFut, T, TFut>(
    listener: tokio::net::UnixListener,
    mut health: HealthRegistry,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
    handler: H,
    teardown: T,
) -> std::io::Result<UnixIpcLifecycleReport>
where
    H: Fn(tokio::net::UnixStream, Arc<HealthRegistry>) -> HFut + Send + Sync + 'static,
    HFut: Future<Output = ()> + Send + 'static,
    T: FnOnce() -> TFut,
    TFut: Future<Output = ()>,
{
    let service_name = health.service_name().to_string();
    let _socket_guard = listener
        .local_addr()
        .ok()
        .and_then(|addr| addr.as_pathname().map(Path::to_path_buf))
        .map(SocketCleanupGuard::capture);

    let draining = Arc::new(AtomicBool::new(false));
    attach_lifecycle_check(&mut health, Arc::clone(&draining), shutdown.clone());
    let health = Arc::new(health);
    let handler = Arc::new(handler);

    let mut tasks = tokio::task::JoinSet::new();
    let mut accept_err: Option<std::io::Error> = None;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                draining.store(true, Ordering::SeqCst);
                tracing::info!(
                    service = %service_name,
                    "sinal de encerramento recebido; interrompendo novas conexões IPC Unix"
                );
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let handler = Arc::clone(&handler);
                        let health = Arc::clone(&health);
                        tasks.spawn(async move {
                            handler(stream, health).await;
                        });
                    }
                    Err(err) => {
                        draining.store(true, Ordering::SeqCst);
                        accept_err = Some(err);
                        break;
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    drop(listener);

    let mut aborted_tasks = 0usize;
    if !tasks.is_empty() {
        tracing::info!(
            service = %service_name,
            active_tasks = tasks.len(),
            timeout_ms = drain_timeout.as_millis() as u64,
            "drenando conexões IPC Unix ativas"
        );
        let drained = tokio::time::timeout(drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;

        if drained.is_err() {
            aborted_tasks = tasks.len();
            tracing::warn!(
                service = %service_name,
                remaining_tasks = aborted_tasks,
                timeout_ms = drain_timeout.as_millis() as u64,
                "timeout de drenagem IPC Unix expirado; abortando tarefas restantes"
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    tracing::info!(service = %service_name, "executando callback de teardown do serviço IPC Unix");
    teardown().await;

    drop(_socket_guard);

    if let Some(err) = accept_err {
        return Err(err);
    }

    Ok(UnixIpcLifecycleReport {
        drained_cleanly: aborted_tasks == 0,
        aborted_tasks,
    })
}
