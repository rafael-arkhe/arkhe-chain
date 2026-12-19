//! Shared SQLite writer-actor and drainable read-only connection pool harness.
//!
//! All `arkhe-runtime` SQLite gateways use this module so every writer actor
//! shares identical bounded-queue backpressure, cooperative async `shutdown()`,
//! synchronous `Drop` fallback (without touching `tokio::task::spawn_blocking`),
//! and exit-time `PRAGMA wal_checkpoint(TRUNCATE)` execution after pooled
//! read-only connections have been closed.

#[cfg(feature = "sqlite-activation")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "sqlite-activation")]
use std::sync::Arc;
use std::sync::{Mutex, RwLock};
#[cfg(feature = "sqlite-activation")]
use tokio::sync::Semaphore;
use tokio::sync::{mpsc, oneshot};

/// Error returned when dispatching a command to a [`SqliteWriterActor`].
#[derive(Debug)]
pub(crate) enum WriterActorError<E> {
    Overloaded,
    Closed,
    Inner(E),
}

/// Dedicated OS-thread writer actor with bounded mpsc queue, idempotent async
/// `shutdown()`, synchronous `Drop` fallback, and exit-time WAL checkpoint hook.
pub(crate) struct SqliteWriterActor<Cmd> {
    tx: RwLock<Option<mpsc::Sender<Cmd>>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl<Cmd: Send + 'static> SqliteWriterActor<Cmd> {
    /// Spawn a dedicated OS thread that owns `state`, processes commands in FIFO
    /// order until all senders close, and runs `on_exit(&mut state)` before exiting.
    pub(crate) fn spawn<State, F, OnExit>(
        thread_name: impl Into<String>,
        queue_capacity: usize,
        mut state: State,
        mut handle_cmd: F,
        on_exit: OnExit,
    ) -> Self
    where
        State: Send + 'static,
        F: FnMut(&mut State, Cmd) + Send + 'static,
        OnExit: FnOnce(&mut State) + Send + 'static,
    {
        let cap = queue_capacity.max(1);
        let name = thread_name.into();
        let (tx, mut rx) = mpsc::channel::<Cmd>(cap);
        let handle = std::thread::Builder::new()
            .name(name.clone())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    handle_cmd(&mut state, cmd);
                }
                on_exit(&mut state);
            })
            .unwrap_or_else(|e| panic!("spawn {name} OS thread failed: {e}"));

        Self {
            tx: RwLock::new(Some(tx)),
            join_handle: Mutex::new(Some(handle)),
        }
    }

    /// Enqueue a command without blocking and await its reply.
    pub(crate) async fn call<T, E, F>(&self, make_cmd: F) -> Result<T, WriterActorError<E>>
    where
        F: FnOnce(oneshot::Sender<Result<T, E>>) -> Cmd,
    {
        let sender = {
            let guard = self.tx.read().unwrap_or_else(|e| e.into_inner());
            guard.clone().ok_or(WriterActorError::Closed)?
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        match sender.try_send(make_cmd(reply_tx)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(WriterActorError::Overloaded);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(WriterActorError::Closed);
            }
        }
        match reply_rx.await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => Err(WriterActorError::Inner(err)),
            Err(_) => Err(WriterActorError::Closed),
        }
    }

    /// Enqueue a command and wait synchronously for its reply.
    #[cfg(feature = "sqlite-dispatch")]
    pub(crate) fn call_blocking<T, E, F>(&self, make_cmd: F) -> Result<T, WriterActorError<E>>
    where
        F: FnOnce(std::sync::mpsc::SyncSender<Result<T, E>>) -> Cmd,
    {
        let sender = {
            let guard = self.tx.read().unwrap_or_else(|e| e.into_inner());
            guard.clone().ok_or(WriterActorError::Closed)?
        };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        match sender.try_send(make_cmd(reply_tx)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(WriterActorError::Overloaded);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(WriterActorError::Closed);
            }
        }
        match reply_rx.recv() {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => Err(WriterActorError::Inner(err)),
            Err(_) => Err(WriterActorError::Closed),
        }
    }

    /// Close the command channel, drain all queued writes, run the exit WAL
    /// checkpoint hook, and join the OS writer thread asynchronously.
    ///
    /// Idempotent: subsequent calls and `Drop` become no-ops.
    pub(crate) async fn shutdown(&self) {
        {
            let mut guard = self.tx.write().unwrap_or_else(|e| e.into_inner());
            guard.take();
        }
        let handle = {
            let mut guard = self.join_handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(h) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = h.join();
            })
            .await;
        }
    }
}

impl<Cmd> Drop for SqliteWriterActor<Cmd> {
    fn drop(&mut self) {
        {
            let mut guard = self.tx.write().unwrap_or_else(|e| e.into_inner());
            guard.take();
        }
        let handle = {
            let mut guard = self.join_handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(h) = handle {
            if h.thread().id() != std::thread::current().id() {
                let _ = h.join();
            }
        }
    }
}

/// Bounded pool of read-only SQLite connections that can be drained and closed
/// before the writer actor runs `PRAGMA wal_checkpoint(TRUNCATE)`.
#[cfg(feature = "sqlite-activation")]
pub(crate) struct SqliteReaderPool<R> {
    open_fn: Arc<dyn Fn() -> Result<R, String> + Send + Sync>,
    max_readers: usize,
    permits: Arc<Semaphore>,
    closed: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<R>>>,
}

#[cfg(feature = "sqlite-activation")]
impl<R: Send + 'static> SqliteReaderPool<R> {
    /// Create a new read-only connection pool. When `prewarm` is `true`, up to
    /// `max_readers` connections are opened eagerly.
    pub(crate) fn new<F>(max_readers: usize, prewarm: bool, open_fn: F) -> Self
    where
        F: Fn() -> Result<R, String> + Send + Sync + 'static,
    {
        let size = max_readers.max(1);
        let open_fn = Arc::new(open_fn);
        let mut conns = Vec::with_capacity(size);
        if prewarm {
            for _ in 0..size {
                if let Ok(conn) = (open_fn)() {
                    conns.push(conn);
                }
            }
        }
        Self {
            open_fn,
            max_readers: size,
            permits: Arc::new(Semaphore::new(size)),
            closed: Arc::new(AtomicBool::new(false)),
            conns: Arc::new(Mutex::new(conns)),
        }
    }

    /// Execute a read-only query on a pooled connection via `spawn_blocking`.
    pub(crate) async fn read<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&R) -> Result<T, String> + Send + 'static,
    {
        if self.closed.load(Ordering::Acquire) {
            return Err("reader pool closed".to_string());
        }
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "reader pool closed".to_string())?;
        if self.closed.load(Ordering::Acquire) {
            return Err("reader pool closed".to_string());
        }
        let existing = {
            let mut guard = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            guard.pop()
        };
        let open_fn = Arc::clone(&self.open_fn);
        let (conn, res) = tokio::task::spawn_blocking(move || {
            let conn = match existing {
                Some(c) => c,
                None => match (open_fn)() {
                    Ok(c) => c,
                    Err(e) => return (None, Err(e)),
                },
            };
            let res = f(&conn);
            (Some(conn), res)
        })
        .await
        .map_err(|e| format!("reader blocking task failed: {e}"))?;

        if let Some(conn) = conn {
            if !self.closed.load(Ordering::Acquire) {
                let mut guard = self.conns.lock().unwrap_or_else(|e| e.into_inner());
                guard.push(conn);
            }
            // Otherwise `conn` is dropped immediately here, closing the SQLite handle.
        }
        res
    }

    /// Execute a synchronous read-only query on a short-lived connection that is
    /// closed immediately before returning.
    pub(crate) fn read_sync<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&R) -> Result<T, String>,
    {
        if self.closed.load(Ordering::Acquire) {
            return Err("reader pool closed".to_string());
        }
        let conn = (self.open_fn)()?;
        f(&conn)
    }

    /// Reject new reads, wait for all in-flight reads to finish, and close every
    /// cached read-only SQLite connection so subsequent WAL truncation succeeds.
    ///
    /// Idempotent: subsequent calls and `Drop` are safe no-ops.
    pub(crate) async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _all_permits = self
            .permits
            .acquire_many(self.max_readers as u32)
            .await
            .ok();
        {
            let mut guard = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            guard.clear();
        }
        self.permits.close();
    }
}

#[cfg(feature = "sqlite-activation")]
impl<R> Drop for SqliteReaderPool<R> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.permits.close();
        let mut guard = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}
